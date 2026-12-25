"""Lockly smart lock Home Assistant integration."""
from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime, timedelta, timezone

import aiohttp
import voluptuous as vol
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.event import async_call_later, async_track_time_interval
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import (
    NO_CREDENTIAL_SLOTS,
    api_cached_status,
    api_get_devices,
    api_get_heartbeat,
    api_get_lock_history,
    api_add_guest,
    api_delete_guest,
    api_list_guests,
    api_lock,
    api_login,
    api_query_lock_status,
    api_query_lock_log,
    api_query_lock_log_paged,
    api_query_passwords,
    build_lock_cmd,
    build_query_pwd_cmd,
    build_query_status_cmd,
    build_query_lock_settings_cmd,
    build_set_auto_lock_cmd,
    build_set_lock_settings_cmd,
    disable_auto_lock_in_settings,
    enable_auto_lock_in_settings,
    build_unlock_cmd,
    api_unlock,
    dedupe_credentials,
    describe_open_type,
    parse_ack,
    parse_lock_settings_ack,
    parse_set_auto_lock_ack,
    parse_set_lock_settings_ack,
    parse_pwd_list_ack,
    host_password_from,
    is_transient_cod,
    lock_timezone,
    paging_window,
    token_renewal_delay,
)
from .capabilities import LockCapabilities, resolve_capabilities
from .mqtt import LocklyMQTTManager
from .const import (
    CONF_EMAIL,
    CONF_PASSWORD,
    DOMAIN,
    HISTORY_INITIAL_DELAY_SECONDS,
    HISTORY_INTERVAL_SECONDS,
    HISTORY_LOOKBACK_DAYS,
    LIVE_INIT_MAX_ATTEMPTS,
    LIVE_INIT_REARM_SECONDS,
    MATTER_HUB_PREFIX,
    SCAN_INTERVAL_SECONDS,
    SENDDATA_RETRY_DELAY_SECONDS,
    SERVICE_ADD_GUEST,
    SERVICE_DELETE_GUEST,
    SERVICE_DISABLE_NATIVE_AUTO_LOCK,
    SERVICE_ENABLE_NATIVE_AUTO_LOCK,
    SERVICE_LIST_GUESTS,
    TOKEN_RENEW_MIN_SECONDS,
)

_LOGGER = logging.getLogger(__name__)


# A lock id that has been through a floating-point number and come back wrong.
#
# Lockly device ids are long runs of hex, and plenty of them are all digits.
# Home Assistant's YAML editor parses one in JavaScript, which has no integer
# type wide enough, so an unquoted id above 2**53 arrives as
# 2.5002100303347123e+23 — the digits are gone before any of this code runs and
# nothing can recover them. All that is left is to recognise the shape and say
# so, because the bare symptom is a service that quietly matches no lock.
#
# The dot is what makes this safe to match on: a real id never contains one.
_MANGLED_ID = re.compile(r"^\d+\.\d+([eE][+-]?\d+)?$")


def _rate_rssi(rssi: int | None) -> str:
    """Lockly's own wording for a signal level (DetectionHubInfo thresholds)."""
    if rssi is None:
        return "unknown"
    if rssi >= -70:
        return "strong"
    if rssi >= -80:
        return "fair"
    return "weak"

PLATFORMS = ["binary_sensor", "lock", "sensor"]

# Per-lock fields set by something other than a status reading — the MQTT
# battery push and the access-log poll — which a poll rebuilding a lock's data
# from a fresh status must carry over rather than drop.
_CARRIED_FIELDS = ("battery_percent", "last_access_event")


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    coordinator = LocklyCoordinator(hass, entry)

    try:
        await coordinator.async_config_entry_first_refresh()
    except ConfigEntryAuthFailed:
        # A login that succeeded before the failure has already scheduled its
        # renewal; this coordinator is about to be discarded, so cancel it.
        await coordinator.async_shutdown()
        raise
    except Exception as exc:
        await coordinator.async_shutdown()
        raise ConfigEntryNotReady from exc

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    coordinator.async_start_history_polling()
    coordinator._mqtt_manager = LocklyMQTTManager(hass, coordinator)
    await coordinator._mqtt_manager.async_start()
    _register_services(hass, coordinator)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unloaded:
        coordinator: LocklyCoordinator = hass.data[DOMAIN].pop(entry.entry_id)
        await coordinator.async_shutdown()
        # The services are domain-wide, so only tear them down with the last
        # entry — otherwise unloading one account removes them for the others.
        if not hass.data[DOMAIN]:
            for svc in (
                SERVICE_LIST_GUESTS,
                SERVICE_ADD_GUEST,
                SERVICE_DELETE_GUEST,
                SERVICE_ENABLE_NATIVE_AUTO_LOCK,
                SERVICE_DISABLE_NATIVE_AUTO_LOCK,
            ):
                hass.services.async_remove(DOMAIN, svc)
            hass.data.pop(DOMAIN, None)
    return unloaded


class LocklyCoordinator(DataUpdateCoordinator):
    """Polls all Lockly locks and maintains session state."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(seconds=SCAN_INTERVAL_SECONDS),
        )
        self.config_entry = entry
        self.email: str = entry.data[CONF_EMAIL]
        self.password: str = entry.data[CONF_PASSWORD]
        self.jwt: str | None = None
        self.des3_key: bytes | None = None
        self.locks: list[dict] = []
        self._session: aiohttp.ClientSession | None = None
        # True until we confirm cached-status is unsupported for this hub.
        self._cache_supported: bool = True
        # Lock ID -> live-status attempts so far.  Present means still trying;
        # removed means either seeded successfully or given up on.
        self._live_init_attempts: dict[str, int] = {}
        # Lock ID -> loop time at which a given-up lock may be probed again.
        self._live_init_retry_at: dict[str, float] = {}
        # Access log polling state.
        self._history_cursors: dict[str, int] = {}  # lock_id -> LAST_EVENT_SYNC_TIME ms
        self._history_cancel: list = []
        # Per-lock frame capabilities, learned from the lock type each lock
        # reports in its status ACK.  Until then the app's own fallback applies.
        self._capabilities: dict[str, LockCapabilities] = {}
        # Last nonce each lock returned; replayed in the next command it receives.
        self._nonces: dict[str, str] = {}
        # Host password read from each lock, which is authoritative over the
        # cloud's "hc" copy.  None means "queried and the lock had no slot 0".
        self._host_passwords: dict[str, str | None] = {}
        # Locks whose cloud access log is barren and whose cursor never moves;
        # these are read from the lock itself instead.
        self._cloud_history_exhausted: set[str] = set()
        # Record ids already surfaced from a lock's own log, so re-reading it
        # does not re-fire events for activity we have already reported.
        self._seen_log_ids: dict[str, set] = {}
        # The same for the cloud log: (tm, co, id) of each event already fired.
        self._seen_cloud_events: dict[str, set[tuple]] = {}
        # Locks whose bulk log read has failed; these use the paged query only.
        self._prefer_paged_log: set[str] = set()
        # Locks whose access log has been read this session.  Reading it wakes
        # the lock, so it is done once and then only on request.
        self._lock_log_read: set[str] = set()
        # Locks whose failed read has been given its one retry this session.
        self._lock_log_retried: set[str] = set()
        # Locks observed reporting a CLOSED door circuit, which only a fitted
        # sensor can produce.  Used to gate the door sensor entity.
        self._door_sensor_proven: set[str] = set()
        # Lock ID -> last radio reading from a deviceInfoRequest, on demand only.
        self._signal: dict[str, dict] = {}
        # MQTT push configuration from getHeartbeatTime.  The broker authorises
        # subscriptions by client identity, and client_id is the only one the
        # API exposes; None means we never got it and fall back to defaults.
        self.mqtt_client_id: str | None = None
        self.mqtt_host: str | None = None
        self.mqtt_port: int | None = None
        # Cancels the pending login-token renewal, when one is scheduled.
        self._token_renewal_cancel = None

    async def _ensure_session(self) -> None:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()

    async def _login(self) -> None:
        """Log in and fetch what a session needs: token, locks, key and broker.

        Nothing is replaced until the login and the device list have both
        succeeded, so a renewal that fails part way leaves the current session
        whole instead of a new token paired with the old key.
        """
        await self._ensure_session()
        jwt = await api_login(self._session, self.email, self.password)
        if not jwt:
            raise ConfigEntryAuthFailed("Lockly login failed — check email/password")
        locks, des3_key = await api_get_devices(self._session, jwt, self.email)
        if not locks:
            raise UpdateFailed("Lockly: no locks found after login")
        self.jwt, self.locks, self.des3_key = jwt, locks, des3_key
        # Fetch the broker address before (re)connecting — its host is a real
        # second candidate (see LocklyMQTTManager._brokers). Uses the config
        # entry id as a stable per-install device id, standing in for the app's.
        #
        # Its client_id is NOT the source of the app's username prefix. That
        # prefix is the Team ID typed at login (see mqtt._mqtt_username); this
        # value has only ever come back as an echo of the device id we send.
        heartbeat = await api_get_heartbeat(
            self._session, self.jwt, self.des3_key, self.config_entry.entry_id
        )
        if heartbeat:
            client_id = heartbeat.get("client_id")
            # The endpoint echoes back the device id it was given rather than
            # assigning one, so an equal value carries no information.  Treating
            # it as real builds the broker username "{our own id}_{email}", and
            # the broker rejects that outright where the bare email is at least
            # accepted.  A fabricated identity is worse than none.
            echoed = bool(client_id) and client_id == self.config_entry.entry_id
            self.mqtt_client_id = None if echoed else client_id
            self.mqtt_host = heartbeat.get("host")
            self.mqtt_port = heartbeat.get("port")
            _LOGGER.info(
                "Lockly: MQTT config from getHeartbeatTime — client_id=%s host=%s port=%s",
                "echoed back (ignored)" if echoed
                else ("present" if self.mqtt_client_id else "absent"),
                self.mqtt_host or "(default)",
                self.mqtt_port or "(default)",
            )
        self._schedule_token_renewal()

    async def _authenticate(self) -> None:
        await self._login()
        # The MQTT broker authenticates with the JWT, so a new token needs a
        # fresh session or push stops silently.
        mqtt = getattr(self, "_mqtt_manager", None)
        if mqtt is not None:
            await mqtt.async_reconnect()
        self._cache_supported = True
        self._live_init_attempts = {lock["ID"]: 0 for lock in self.locks}
        self._live_init_retry_at.clear()
        _LOGGER.info("Lockly: authenticated, found %d lock(s)", len(self.locks))
        for lock in self.locks:
            name = lock.get("na") or lock.get("blename") or lock["ID"]
            missing = [f for f in ("mc", "hc") if not lock.get(f)]
            if missing:
                _LOGGER.warning(
                    "Lockly: lock %s is missing %s — commands will fail without it",
                    name, ", ".join(missing),
                )
            # An empty hubid is not a fault. It means the lock talks to WiFi
            # directly with no hub to relay through, which is normal hardware
            # and works: senddata cannot serve those locks, and commands go over
            # the broker instead. This warned until 0.7.5, on locks that were
            # locking and unlocking perfectly.
            elif not lock.get("hubid"):
                _LOGGER.info(
                    "Lockly: lock %s has no hub — it is WiFi-native, so commands "
                    "go over the MQTT transport rather than senddata",
                    name,
                )
            # Model/firmware/topology only; mc, hc, iotsecret and iotprodkey are
            # credentials and must never reach the log.  clientId and iotdm are
            # reported as present/absent rather than by value: whether they are
            # populated is the diagnostic, and the values are device identities.
            _LOGGER.debug(
                "Lockly lock %s: model=%s fw=%s hub=%s hubver=%s gw=%s/%s "
                "dutype=%s ekey=%s otlk=%s subadm=%s/%s iotdm=%s clientId=%s caps=%s",
                name, lock.get("mod"), lock.get("fwv"),
                lock.get("hubid") or "(none)", lock.get("hubver"),
                lock.get("gwModel"), lock.get("gwver"),
                lock.get("dutype"), lock.get("ekeyType") or "(empty)",
                lock.get("otlkmod"), lock.get("subadm"), lock.get("secondAdm"),
                "set" if lock.get("iotdm") else "empty",
                "set" if lock.get("clientId") else "empty",
                self._caps_for(lock),
            )

    def _schedule_token_renewal(self, delay: float | None = None) -> None:
        """Arrange the next login, an hour before the current token expires.

        Lockly's tokens last 24 hours and nothing else here asks for a new one:
        the poll uses whatever it was given at startup, for as long as Home
        Assistant runs. The broker checks the token only when a connection is
        made, so an expired one goes unnoticed until the first reconnect, which
        is then refused with rc=5.
        """
        if self._token_renewal_cancel is not None:
            self._token_renewal_cancel()
        if delay is None:
            delay = token_renewal_delay(self.jwt, time.time())
        self._token_renewal_cancel = async_call_later(
            self.hass, delay, self._async_renew_token
        )
        _LOGGER.debug("Lockly: next login-token renewal in %.1f h", delay / 3600)

    async def _async_renew_token(self, _now=None) -> None:
        """Timer callback: renew the token and hand it to the MQTT client."""
        self._token_renewal_cancel = None
        if not await self.async_renew_login():
            self._schedule_token_renewal(TOKEN_RENEW_MIN_SECONDS)
            return
        mqtt = getattr(self, "_mqtt_manager", None)
        if mqtt is not None:
            mqtt.async_update_credentials()

    async def async_renew_login(self) -> bool:
        """Log in afresh and keep everything else as it is.

        Not ``_authenticate``: that also re-arms the cachedstatus probe and the
        live status query, and the live query wakes every lock over Bluetooth.
        A new token is no reason to wake anything. Returns False, keeping the
        current session, if the login fails.
        """
        try:
            await self._login()
        except (ConfigEntryAuthFailed, UpdateFailed) as err:
            _LOGGER.warning(
                "Lockly: could not renew the login token (%s) — keeping the "
                "current one for now",
                err,
            )
            return False
        except Exception:  # noqa: BLE001 - a timer callback; its retries must survive
            _LOGGER.exception("Lockly: login-token renewal failed unexpectedly")
            return False
        return True

    def _caps_for(self, lock: dict) -> LockCapabilities:
        """Capabilities for a lock, using its reported lock type when known."""
        lock_id = lock["ID"]
        if lock_id not in self._capabilities:
            self._capabilities[lock_id] = resolve_capabilities(lock)
        return self._capabilities[lock_id]

    def _learn_from_status(self, lock: dict, status: dict) -> None:
        """Record the lock type and nonce a status response revealed."""
        lock_id = lock["ID"]
        lock_type = status.get("lock_type")
        if lock_type is not None:
            known = self._capabilities.get(lock_id)
            if known is None or known.lock_type != lock_type:
                caps = resolve_capabilities(lock, lock_type=lock_type)
                self._capabilities[lock_id] = caps
                _LOGGER.debug(
                    "Lockly: lock %s reports %s",
                    lock.get("na") or lock.get("blename") or lock_id, caps,
                )
                if caps.needs_firmware_check:
                    _LOGGER.warning(
                        "Lockly: lock %s (type %d) selects its command format by "
                        "firmware version, which is not implemented — falling back "
                        "to the 0x22 frame. Please report this on GitHub.",
                        lock.get("blename") or lock_id, caps.lock_type,
                    )
        # A door-circuit reading of "closed" can only come from a fitted sensor —
        # an unfitted one is an open circuit and always reads open.  So observing
        # closed once proves a sensor exists, and from then on an "open" reading
        # for that lock means the door, not a missing sensor.  Locks that never
        # read closed are left unproven, which is the honest answer: their
        # constant "open" is indistinguishable from having no sensor at all.
        if status.get("door_sensor_open") is False and lock_id not in self._door_sensor_proven:
            self._door_sensor_proven.add(lock_id)
            _LOGGER.info(
                "Lockly: %s has a working door sensor (reported a closed door)",
                lock.get("na") or lock.get("blename") or lock_id,
            )

        nonce = status.get("ble_nonce")
        if nonce:
            self._nonces[lock_id] = nonce

    async def _async_update_data(self) -> dict:
        await self._ensure_session()

        if not self.jwt or self.des3_key is None or not self.locks:
            await self._authenticate()

        result: dict = {}
        any_ok = False
        cache_failed_count = 0
        cache_queried = 0

        for lock in self.locks:
            lock_id = lock["ID"]
            status = None

            # cachedstatus is the hub's own cache, so a lock with no hub cannot
            # answer it: every call comes back cod=930 and says nothing.
            if self._cache_supported and lock.get("hubid"):
                cache_queried += 1
                status = await api_cached_status(
                    self._session, self.jwt, self.des3_key, self.email, lock
                )
                if status is None:
                    cache_failed_count += 1

            # Live query to seed initial state when the cache is unavailable.
            # Bounded retries, one per poll cycle: discarding after a single
            # attempt meant a transient NACK or hub relay timeout cost the lock
            # its state — and its door sensor entity — until HA restarted. The
            # cap is what stops this being a poll loop, because every attempt
            # wakes the lock and some models beep when woken.
            #
            # An attempt is only spent when some transport can reach the lock.
            # A hubless lock is reached over MQTT alone, which is not connected
            # yet during the first poll after a restart.
            attempts = self._live_init_attempts.get(lock_id)
            if status is None and attempts is not None and self._live_query_possible(lock):
                attempts += 1
                self._live_init_attempts[lock_id] = attempts
                status = await self._query_live_status(lock)
                if status:
                    del self._live_init_attempts[lock_id]
                elif attempts >= LIVE_INIT_MAX_ATTEMPTS:
                    del self._live_init_attempts[lock_id]
                    self._live_init_retry_at[lock_id] = (
                        self.hass.loop.time() + LIVE_INIT_REARM_SECONDS
                    )
                    _LOGGER.warning(
                        "Lockly: %s returned no status in %d attempts — its "
                        "state and door sensor stay unavailable for now; "
                        "retrying quietly every %d minutes",
                        lock.get("na") or lock.get("blename") or lock_id,
                        LIVE_INIT_MAX_ATTEMPTS,
                        LIVE_INIT_REARM_SECONDS // 60,
                    )
            elif status is None and lock_id in self._live_init_retry_at:
                # A lock we gave up on. One probe per interval, so a hub that
                # comes back is picked up on its own — previously the only
                # recovery was restarting HA, which meant a lock could sit
                # stateless indefinitely after a transient hub failure. Silent
                # on failure: the warning above was already logged once, and
                # repeating it every interval would just be noise.
                if (
                    self.hass.loop.time() >= self._live_init_retry_at[lock_id]
                    and self._live_query_possible(lock)
                ):
                    self._live_init_retry_at[lock_id] = (
                        self.hass.loop.time() + LIVE_INIT_REARM_SECONDS
                    )
                    status = await self._query_live_status(lock, quiet=True)
                    if status:
                        del self._live_init_retry_at[lock_id]
                        _LOGGER.info(
                            "Lockly: %s is responding again",
                            lock.get("na") or lock.get("blename") or lock_id,
                        )

            if status:
                self._learn_from_status(lock, status)
                # Rebuilt from the lock list and this reading, except for the
                # fields that only ever arrive by another route. Dropping them
                # here meant every poll that returned a status erased the
                # battery percentage the lock had pushed over MQTT, and the
                # sensor fell back to a voltage figure until the next push
                # (#10), and erased the last access event until the next
                # history poll. Only these two are carried: a stale reading of
                # anything the status itself reports must not outlive it.
                previous = (self.data or {}).get(lock_id, {})
                result[lock_id] = {
                    **lock,
                    **{k: previous[k] for k in _CARRIED_FIELDS if k in previous},
                    **status,
                    # Only meaningful once a closed reading has proven a sensor
                    # exists; before that an "open" circuit is indistinguishable
                    # from no sensor being fitted.
                    "wired_door_sensor_connected": lock_id in self._door_sensor_proven,
                }
                if self.data is not None:
                    # In place now rather than when the poll ends, so whatever
                    # arrives while the other locks are queried builds on this
                    # reading instead of being overwritten by it.
                    self.data = {**self.data, lock_id: result[lock_id]}
                any_ok = True
            elif self.data and lock_id in self.data:
                result[lock_id] = self.data[lock_id]
                any_ok = True  # kept from previous good state
            else:
                result[lock_id] = dict(lock)

        if self._cache_supported and cache_queried and cache_failed_count == cache_queried:
            _LOGGER.info(
                "Lockly: cachedstatus unsupported for this hub (hub firmware too old) — "
                "state will only update after HA commands"
            )
            self._cache_supported = False

        # Every lock failing can mean the login has gone bad, so the next cycle
        # logs in afresh. Hubless locks do not count towards that: their REST
        # calls fail with cod=930 by design, whatever the login. Counting them
        # dropped the token on every startup of an all-hubless account, two
        # seconds before MQTT connected with it (#16).
        if not any_ok and any(lock.get("hubid") for lock in self.locks):
            _LOGGER.warning("All lock queries failed — forcing re-login next cycle")
            self.jwt = None

        # One slow lock can hold a poll open for half a minute. An access log, a
        # push or a command's result that landed on another lock meanwhile is
        # newer than what was gathered above. Returning the older copy put the
        # old lock state back and wiped Last Access (#10).
        current = self.data or {}
        return {lock_id: current.get(lock_id, data) for lock_id, data in result.items()}

    async def _refresh_nonce(self, lock: dict) -> str | None:
        """Live status query immediately before a command, to sync the nonce.

        The lock replays the nonce from its own last status response, and that
        value changes as the lock is used (physical entry, BLE reconnect).  A
        stale nonce gets the command NACKed, so we refresh it rather than
        trusting whatever we last saw — which may be from hours ago.
        """
        lock_id = lock["ID"]
        # By whichever transport reaches the lock. This used senddata alone,
        # which a hubless lock refuses with cod=930, logged before every
        # command (#16).
        status = await self._query_live_status(lock)
        if status:
            self._learn_from_status(lock, status)
            self._publish_status(lock, status)
        else:
            _LOGGER.debug(
                "Lockly: pre-command status query failed for %s — reusing last "
                "known nonce, which the lock may reject",
                lock.get("blename") or lock_id,
            )
        return self._nonces.get(lock_id)

    async def _resolve_host_password(self, lock: dict, nonce: str | None) -> str | None:
        """Read the host password from the lock, caching it for the session.

        The cloud's ``hc`` is a copy that the app updates locally whenever the
        host code changes on the lock, so it can be stale — and a stale password
        is rejected with BLE error FF ("wrong password").  Asking the lock is
        what the app itself does; ``hc`` stays as the fallback.
        """
        lock_id = lock["ID"]
        if lock_id in self._host_passwords:
            return self._host_passwords[lock_id]

        if self._mqtt_only(lock):
            # senddata refuses a hubless lock with cod=930; the broker carries
            # the same credential query.
            entries = await self._mqtt_credentials(lock, nonce)
        else:
            entries = await api_query_passwords(
                self._session, self.jwt, self.email, self.des3_key, lock,
                nonce=nonce, caps=self._caps_for(lock),
            )
        if entries is None:
            # Do not cache a failure — a transient hub timeout should be retried.
            return None

        host_pwd = host_password_from(entries)
        self._host_passwords[lock_id] = host_pwd
        cloud_hc = str(lock.get("hc") or "")
        # Per-entry shape, so a misaligned walk is visible rather than inferred:
        # a wrong step yields implausible user_type or length values.  Lengths
        # only — never the passwords themselves.
        _LOGGER.debug(
            "Lockly: lock %s credential entries (type/slot/len): %s",
            lock.get("blename") or lock_id,
            [
                (e.get("user_type"), e.get("pwd_id"), len(e.get("password") or ""))
                for e in entries
            ],
        )
        _LOGGER.warning(
            "Lockly: lock %s reports %d credential(s), slots %s; host slot 0 "
            "present=%s, matches cloud hc=%s",
            lock.get("blename") or lock_id,
            len(entries),
            sorted({e.get("pwd_id") for e in entries}),
            host_pwd is not None,
            (host_pwd == cloud_hc) if host_pwd is not None else "n/a",
        )
        return host_pwd

    async def _send_command(self, lock_id: str, *, unlock: bool) -> bool:
        lock = self._get_lock(lock_id)
        if lock is None:
            _LOGGER.warning("Lockly: lock_id %s is not in the discovered lock list", lock_id)
            return False
        if self._mqtt_only(lock):
            return await self._send_command_mqtt_only(lock, unlock=unlock)
        nonce = await self._refresh_nonce(lock)
        host_pwd = await self._resolve_host_password(lock, nonce)
        action = api_unlock if unlock else api_lock
        result: dict = {}
        ok = await action(
            self._session, self.jwt, self.email, self.des3_key, lock,
            nonce=nonce, caps=self._caps_for(lock),
            lock_pwd_override=host_pwd, result=result,
        )
        # A timeout somewhere in the chain deserves the same call again before
        # anything else: the MQTT fallback below only helps accounts whose
        # senddata is permanently refused, so on a hub that merely timed out it
        # substitutes a transport with no route for one that briefly failed.
        if not ok and is_transient_cod(result.get("cod")):
            _LOGGER.info(
                "Lockly: %s for %s failed with a transient cod=%s, retrying once",
                "unlock" if unlock else "lock",
                lock.get("na") or lock.get("blename") or lock_id,
                result.get("cod"),
            )
            await asyncio.sleep(SENDDATA_RETRY_DELAY_SECONDS)
            nonce = await self._refresh_nonce(lock)
            ok = await action(
                self._session, self.jwt, self.email, self.des3_key, lock,
                nonce=nonce, caps=self._caps_for(lock),
                lock_pwd_override=host_pwd,
            )
        if ok:
            self._set_optimistic_lock_state(lock_id, is_locked=not unlock)
            return True

        # Second transport. The app reaches some locks over the MQTT broker
        # rather than senddata, which is why a few accounts get cod=930 from
        # senddata while their app works fine. No optimistic state update here:
        # a queued publish is not an acted-on command, and the server replies
        # asynchronously on the client topic.
        #
        # Nothing is warned about yet. On a hubless lock senddata refuses every
        # command by design and the broker then carries it, so announcing a
        # failure here put a warning above every successful unlock.
        _LOGGER.info(
            "Lockly: senddata would not carry %s for %s — trying the MQTT transport",
            "unlock" if unlock else "lock",
            lock.get("na") or lock.get("blename") or lock_id,
        )
        if await self._try_mqtt_command(lock, nonce, host_pwd, unlock=unlock):
            return True
        _LOGGER.warning(
            "Lockly: %s failed for %s — senddata refused it and the MQTT "
            "transport did not carry it either; see the errors above",
            "unlock" if unlock else "lock",
            lock.get("na") or lock.get("blename") or lock_id,
        )
        return False

    async def _send_command_mqtt_only(self, lock: dict, *, unlock: bool) -> bool:
        """Lock or unlock a hubless lock, over the broker alone.

        senddata relays through a Secure LINK hub, so for a lock without one the
        pre-command status and credential reads, and the command itself, could
        only fail with cod=930. Each of those failures was logged before the
        broker carried the command (#16). _try_mqtt_command re-reads the nonce
        and host password over the broker itself.
        """
        verb = "unlock" if unlock else "lock"
        name = lock.get("na") or lock.get("blename") or lock["ID"]
        if not self._live_query_possible(lock):
            _LOGGER.warning(
                "Lockly: cannot %s %s — it has no hub, so it is reached over MQTT, "
                "which is not connected",
                verb, name,
            )
            return False
        if await self._try_mqtt_command(lock, self._nonces.get(lock["ID"]), None, unlock=unlock):
            return True
        _LOGGER.warning(
            "Lockly: %s failed for %s — the MQTT transport did not carry it; see "
            "the errors above",
            verb, name,
        )
        return False

    async def _mqtt_exchange_raw(
        self, lock: dict, frame_hex: str, quiet: bool = False
    ) -> str | None:
        """Relay a frame over MQTT and return the lock's unparsed ACK."""
        mqtt = getattr(self, "_mqtt_manager", None)
        if mqtt is None or not mqtt.connected:
            return None
        return await mqtt.async_exchange_frame(lock["ID"], frame_hex, quiet=quiet)

    async def _mqtt_exchange(
        self, lock: dict, frame_hex: str, quiet: bool = False
    ) -> dict | None:
        """Relay a status-compatible frame to the lock over MQTT and parse it."""
        ack = await self._mqtt_exchange_raw(lock, frame_hex, quiet)
        if not ack:
            return None
        name = lock.get("na") or lock.get("blename") or lock["ID"]
        parsed = parse_ack(ack, str(lock["mc"]), lock["ID"])
        if not parsed and not quiet:
            # parse_ack already logs the decoded error byte. Say which lock and
            # which path, so this is not mistaken for a senddata failure.
            _LOGGER.warning("Lockly: %s rejected the frame sent over MQTT", name)
        return parsed or None

    @staticmethod
    def _mqtt_only(lock: dict) -> bool:
        """True for a lock that senddata cannot reach but the broker can.

        A lock with no hub talks to the cloud over its own WiFi, and senddata
        relays through a Secure LINK hub, so it refuses those with cod=930.
        Matter hubs (PGH260) are on the broker too, but senddata serves them
        on most accounts, so they keep it and fall back to MQTT only on failure.
        """
        return not lock.get("hubid")

    def _live_query_possible(self, lock: dict) -> bool:
        """Whether any transport could carry a live status query right now."""
        if not self._mqtt_only(lock):
            return True
        mqtt = getattr(self, "_mqtt_manager", None)
        return mqtt is not None and mqtt.connected

    async def _query_live_status(self, lock: dict, quiet: bool = False) -> dict | None:
        """One live status reading, by whichever transport reaches the lock.

        The startup query and the half-hourly re-probe used senddata alone, so a
        hubless lock, which senddata can never reach, sat at `unknown` after
        every restart until someone used it, with its Door entity unavailable
        and its battery blank (#16). The broker carries the same status frame to
        those locks, which refresh_door_state has relied on all along. A Matter
        hub lock tries senddata first and the broker after it.
        """
        frame = build_query_status_cmd(str(lock["mc"]), lock["ID"])
        if self._mqtt_only(lock):
            return await self._mqtt_exchange(lock, frame, quiet)
        status = await api_query_lock_status(
            self._session, self.jwt, self.email, self.des3_key, lock, quiet=quiet
        )
        if status or not str(lock.get("hubid")).startswith(MATTER_HUB_PREFIX):
            return status
        return await self._mqtt_exchange(lock, frame, quiet)

    def _publish_status(self, lock: dict, status: dict) -> None:
        """Merge a parsed status reading into the coordinator's data.

        Whichever transport carried it, a status response is a real reading and
        belongs in front of the entities. The MQTT path used to take the nonce
        and the lock type out of its reply and drop the rest, so on an account
        where `senddata` is refused — where MQTT is the *only* transport — the
        lock and door state parsed from every status query was discarded. A door
        entity could sit stale, or stay unavailable for the life of the run,
        because nothing else ever proved its sensor was fitted. Found and fixed
        locally by the reporter of #5, on locks where it did both.
        """
        lock_id = lock["ID"]
        if not self.data or lock_id not in self.data:
            return
        self.async_set_updated_data({
            **self.data,
            lock_id: {
                **self.data[lock_id],
                **status,
                "wired_door_sensor_connected": lock_id in self._door_sensor_proven,
            },
        })

    async def _mqtt_nonce(self, lock: dict) -> str | None:
        """Fetch a fresh nonce over MQTT when the senddata status query fails."""
        status = await self._mqtt_exchange(
            lock, build_query_status_cmd(str(lock["mc"]), lock["ID"])
        )
        if not status:
            return None
        _LOGGER.info(
            "Lockly: got a status response for %s over MQTT",
            lock.get("na") or lock.get("blename") or lock["ID"],
        )
        # Order matters: _learn_from_status is what adds this lock to the proven
        # set when it reports a closed door, and _publish_status reads that set.
        self._learn_from_status(lock, status)
        self._publish_status(lock, status)
        return status.get("ble_nonce")

    async def _async_set_native_auto_lock(self, lock_id: str, enabled: bool) -> bool:
        """Set Lockly's native Auto-Lock mode over the MQTT device channel."""
        lock = self._get_lock(lock_id)
        if lock is None:
            return False
        mc, uuid = str(lock["mc"]), lock["ID"]
        name = lock.get("na") or lock.get("blename") or uuid

        mqtt = getattr(self, "_mqtt_manager", None)
        if mqtt is None or not mqtt.connected:
            _LOGGER.warning("Lockly: native Auto-Lock requires MQTT for %s", name)
            return False

        nonce = await self._mqtt_nonce(lock)
        if not nonce:
            _LOGGER.warning("Lockly: could not obtain a fresh nonce for %s", name)
            return False

        caps = self._caps_for(lock)
        if not caps.supports_auto_detection_auto_lock:
            _LOGGER.warning(
                "Lockly: native Auto-Detection is not verified for %s (type %d)",
                name, caps.lock_type,
            )
            return False

        query_ack = await self._mqtt_exchange_raw(
            lock, build_query_lock_settings_cmd(mc, uuid, nonce)
        )
        settings = parse_lock_settings_ack(query_ack, mc, uuid) if query_ack else {}
        if "lock_settings_byte" not in settings:
            _LOGGER.warning("Lockly: could not read physical settings for %s", name)
            return False

        current = settings["lock_settings_byte"]
        new_settings = (
            enable_auto_lock_in_settings(current)
            if enabled else disable_auto_lock_in_settings(current)
        )

        auto_ack = await self._mqtt_exchange_raw(
            lock,
            build_set_auto_lock_cmd(
                mc,
                uuid,
                1 if enabled else 0,
                False,
                nonce,
                include_check_door_sensor=caps.supports_detection_door_sensor_when_locked,
            ),
        )
        if not auto_ack or not parse_set_auto_lock_ack(auto_ack, mc, uuid):
            _LOGGER.warning("Lockly: native Auto-Lock write was rejected by %s", name)
            return False

        settings_ack = await self._mqtt_exchange_raw(
            lock, build_set_lock_settings_cmd(mc, uuid, new_settings, nonce)
        )
        if not settings_ack or not parse_set_lock_settings_ack(
            settings_ack, mc, uuid, new_settings
        ):
            _LOGGER.warning("Lockly: Auto-Lock settings write was rejected by %s", name)
            return False

        _LOGGER.info(
            "Lockly: %s native Auto-Detection locking for %s "
            "(settings 0x%02X -> 0x%02X)",
            "enabled" if enabled else "disabled", name, current, new_settings,
        )
        return True

    async def async_enable_native_auto_lock(self, lock_id: str) -> bool:
        """Enable lock-resident Auto-Detection mode."""
        return await self._async_set_native_auto_lock(lock_id, True)

    async def async_disable_native_auto_lock(self, lock_id: str) -> bool:
        """Disable lock-resident Auto-Lock."""
        return await self._async_set_native_auto_lock(lock_id, False)

    async def async_refresh_door_state(self, lock_id: str) -> bool | None:
        """Query the lock and return its freshly measured door state.

        This sends a real BLE status frame and wakes the lock, so it belongs in
        an on-demand service and must not be used on a frequent timer.
        """
        lock = self._get_lock(lock_id)
        if lock is None:
            return None

        status = await self._mqtt_exchange(
            lock, build_query_status_cmd(str(lock["mc"]), lock["ID"])
        )
        if not status:
            return None

        _LOGGER.info(
            "Lockly: got an on-demand door status response for %s over MQTT",
            lock.get("na") or lock.get("blename") or lock["ID"],
        )
        self._learn_from_status(lock, status)
        self._publish_status(lock, status)
        return status.get("door_sensor_open")

    async def _try_mqtt_command(
        self, lock: dict, nonce: str | None, host_pwd: str | None, *, unlock: bool
    ) -> bool:
        """Send a command over MQTT after senddata refused it.

        Where `senddata` fails with cod=930 it fails for *everything*, including
        the status query that supplies the nonce and the credential query that
        supplies the host password. Building a command from a stale nonce and
        the cloud's copy of the password gets it rejected by the lock, which is
        what happened on the first hardware to reach this path. So the
        prerequisites are re-fetched over the same transport before the command
        is built.
        """
        mqtt = getattr(self, "_mqtt_manager", None)
        if mqtt is None or not mqtt.connected:
            return False
        name = lock.get("na") or lock.get("blename") or lock["ID"]

        # Both inputs are re-fetched rather than trusted. Reaching this method
        # means senddata refused the command, and on those accounts it refuses
        # the status and credential queries too — so `nonce` here is whatever
        # was last seen, possibly hours old, and `host_pwd` is the cloud's copy.
        fresh = await self._mqtt_nonce(lock)
        if fresh:
            nonce = fresh

        # Capabilities are read AFTER the nonce query, not before: that query's
        # status ACK is where the real lock type is learned, and it can differ
        # from the lock-list heuristic. Reading caps first meant the command was
        # built with the wrong code — a type-105 PGK728WRHK needs 0x52 but was
        # getting the default 0x22. Reported and diagnosed on issue #3.
        caps = self._caps_for(lock)

        if host_pwd is None:
            host_pwd = self._host_passwords.get(lock["ID"])
        if host_pwd is None:
            entries = await self._mqtt_credentials(lock, nonce)
            if entries is not None:
                host_pwd = host_password_from(entries)
                self._host_passwords[lock["ID"]] = host_pwd

        builder = build_unlock_cmd if unlock else build_lock_cmd
        frame = builder(
            str(lock["mc"]), lock["ID"], host_pwd or str(lock.get("hc") or ""), nonce,
            caps=caps,
        )
        _LOGGER.info(
            "Lockly: retrying %s for %s over MQTT", "unlock" if unlock else "lock", name
        )
        # A parsed ACK means the lock accepted it; a rejection returns None and
        # is already logged with its error byte.
        parsed = await self._mqtt_exchange(lock, frame)
        if parsed is None:
            return False
        _LOGGER.info(
            "Lockly: %s over MQTT succeeded for %s", "unlock" if unlock else "lock", name
        )
        self._set_optimistic_lock_state(lock["ID"], is_locked=not unlock)
        return True

    async def async_read_signal(self, lock: dict) -> dict | None:
        """Read a lock's radio details over MQTT and publish them.

        `bluetooth.rssi` is the hub-to-lock signal strength. It is the one
        measurement that distinguishes a lock that keeps timing out because of
        its radio path from one failing for any other reason, and it cannot be
        inferred from the lock list — nothing in that payload carries a signal
        level.

        Fetched on demand rather than polled. It is a broker round trip, and the
        reading is only meaningful next to a physical change such as moving the
        hub, so a background poll would add traffic for nothing.
        """
        mqtt = getattr(self, "_mqtt_manager", None)
        lock_id = lock["ID"]
        name = lock.get("na") or lock.get("blename") or lock_id
        hub_id = str(lock.get("hubid") or "")
        # The app gates its own "hub connection detection" screen on
        # BluetoothBean.isMatterHub(), which is just hubId.startsWith("PGH260").
        # Older Secure LINK hubs are not on the MQTT device channel at all and
        # the broker answers 3005 for them, so say why instead of reporting a
        # generic no-answer that invites retrying.
        if not hub_id.startswith(MATTER_HUB_PREFIX):
            _LOGGER.warning(
                "Lockly: no signal reading for %s — its hub %s is not a %s "
                "model. Signal strength comes from the Matter hub detection "
                "feature, which older Secure LINK hubs do not support",
                name, hub_id or "(none)", MATTER_HUB_PREFIX,
            )
            return None
        if mqtt is None or not mqtt.connected:
            _LOGGER.warning(
                "Lockly: cannot read signal for %s — no MQTT connection", name
            )
            return None

        info = await mqtt.async_device_info(lock_id)
        if not info:
            # Expected on hubs that are not on the MQTT channel: they answer
            # 3005 "device is offline", already logged by the manager.
            _LOGGER.warning(
                "Lockly: no signal data for %s — the hub did not answer over MQTT",
                name,
            )
            return None

        ble = info.get("bluetooth") or {}
        wifi = info.get("wifi") or {}
        # The app treats a reading older than 15s as expired, so report age
        # rather than presenting a stale number as current.
        last, now = ble.get("rssiLastTimestamp") or 0, ble.get("currentTimestamp") or 0
        age = (now - last) / 1000 if now and last else None
        data = {
            "lock_id": lock_id,
            "name": name,
            "ble_rssi": ble.get("rssi"),
            "ble_rssi_age_s": age,
            "ble_rssi_stale": bool(age is not None and age > 15),
            "hub_wifi_rssi": wifi.get("rssi"),
            "hub_wifi_ssid": wifi.get("ssid"),
            "hub_firmware": (info.get("version") or {}).get("firemwareVersion"),
        }
        _LOGGER.info(
            "Lockly signal %s: ble_rssi=%s dBm (%s%s) hub_wifi=%s dBm ssid=%s",
            name, data["ble_rssi"], _rate_rssi(data["ble_rssi"]),
            ", STALE" if data["ble_rssi_stale"] else "",
            data["hub_wifi_rssi"], data["hub_wifi_ssid"],
        )
        self._signal[lock_id] = data
        if self.data and lock_id in self.data:
            self.async_set_updated_data(
                {**self.data, lock_id: {**self.data[lock_id], **data}}
            )
        self.hass.bus.async_fire("lockly_signal", data)
        return data

    async def _mqtt_credentials(self, lock: dict, nonce: str | None) -> list[dict] | None:
        """Read the credential list over MQTT, for the host password.

        Only the first page: the host credential lives in slot 0, so paging for
        the rest would wake the lock repeatedly for data this path does not use.
        """
        mqtt = getattr(self, "_mqtt_manager", None)
        if mqtt is None:
            return None
        frame = build_query_pwd_cmd(str(lock["mc"]), lock["ID"], 0, nonce)
        ack = await mqtt.async_exchange_frame(lock["ID"], frame)
        if not ack:
            return None
        parsed = parse_pwd_list_ack(
            ack, str(lock["mc"]), lock["ID"],
            five_hundred_group=self._caps_for(lock).supports_500_group_password,
        )
        if parsed is None:
            return None
        return dedupe_credentials(parsed.get("entries") or [])

    async def async_unlock_lock(self, lock_id: str) -> bool:
        return await self._send_command(lock_id, unlock=True)

    async def async_lock_lock(self, lock_id: str) -> bool:
        return await self._send_command(lock_id, unlock=False)

    def _set_optimistic_lock_state(self, lock_id: str, is_locked: bool) -> None:
        if self.data and lock_id in self.data:
            updated = {**self.data, lock_id: {**self.data[lock_id], "is_locked": is_locked}}
            self.async_set_updated_data(updated)

    def _get_lock(self, lock_id: str) -> dict | None:
        lock = next((entry for entry in self.locks if entry["ID"] == lock_id), None)
        if lock is None and _MANGLED_ID.match(str(lock_id).strip()):
            _LOGGER.error(
                "Lockly: lock_id arrived as the number %s rather than an id. A "
                "lock id made only of digits has to be quoted in YAML — "
                'lock_id: "123…" — because Home Assistant\'s editor cannot hold '
                "one that long and rounds it off before this integration sees "
                "it. The original digits are gone by then; copy the id from the "
                "lock's device page and quote it",
                lock_id,
            )
        return lock

    def async_start_history_polling(self) -> None:
        """Register the access log poll timer and do one fetch shortly after setup.

        ``async_track_time_interval`` only fires after a full interval, and HA
        can take minutes to reach this integration, so waiting for the first
        tick leaves Last Access blank for roughly ten minutes after a restart —
        and any restart inside that window resets the clock without a single
        fetch ever happening.  A short initial delay avoids that while still
        staying clear of the startup burst.
        """
        cancel = async_track_time_interval(
            self.hass,
            self._async_poll_history,
            timedelta(seconds=HISTORY_INTERVAL_SECONDS),
        )
        self._history_cancel.append(cancel)
        self._history_cancel.append(
            async_call_later(
                self.hass, HISTORY_INITIAL_DELAY_SECONDS, self._async_poll_history
            )
        )

    @staticmethod
    def _resolve_operator(lock: dict, event: dict) -> tuple[str | None, list[str]]:
        """Best-effort name for whoever triggered an access event.

        ``na`` is only filled in for app-initiated actions.  A keypad or
        fingerprint entry is anonymous there, and the only identifying field is
        ``pid``, the credential slot.  The lock's ``usrarr`` maps slots to names,
        but slot numbers are namespaced per credential type — a fingerprint and a
        passcode can both be pid 1 — and the event does not record which type it
        was.  So resolve only when exactly one user matches, and report the
        candidates rather than picking one arbitrarily.

        Returns (name, ambiguous_candidates).
        """
        stated = str(event.get("na") or "").strip()
        if stated:
            return stated, []
        pid = event.get("pid")
        if pid is None:
            return None, []
        names = set()
        for user in lock.get("usrarr") or []:
            if user.get("pid") != pid:
                continue
            name = f"{user.get('fn') or ''} {user.get('ln') or ''}".strip()
            if name:
                names.add(name)
        candidates = sorted(names)
        if len(candidates) == 1:
            return candidates[0], []
        return None, candidates

    def _history_start_cursor(self) -> int:
        """Where to begin reading the access log on first sync.

        Deliberately 0.  Seeding this to a recent timestamp seemed reasonable —
        it avoids replaying old records — but in practice it returns nothing at
        all for every lock, so ``time`` is not the "events after this" filter it
        looks like.  Passing 0 does return events, so that is what we do, and
        stale records are filtered on the way out instead (see
        ``_is_recent_event``).
        """
        return 0

    async def _maybe_read_lock_log(self, lock: dict, force: bool = False) -> None:
        """Read the lock's access log once per session, unless forced.

        Reading it goes over senddata, which wakes the lock — and a woken lock
        beeps if its BLE sound is enabled, as well as costing battery.  Doing
        that on the recurring poll made locks beep every few minutes, which is
        exactly the trap AGENTS.md warns about: never call senddata from a poll
        loop.

        So the log is read once shortly after setup, and thereafter only when
        asked for via lockly.read_access_log.  The cost of that is a Last Access
        value that does not refresh on its own; the alternative is a lock that
        beeps at the household every five minutes.

        A read that fails is tried once more, on the next history poll.  A lock
        can refuse its log just after a restart and answer minutes later (#10),
        and without a retry Last Access stayed unknown for the whole session.
        One retry and no more: a lock that never answers must not be woken on
        every poll.
        """
        lock_id = lock["ID"]
        if not force and lock_id in self._lock_log_read:
            return
        if not self._live_query_possible(lock):
            # A hubless lock's log comes over MQTT, which is not connected yet
            # shortly after a restart. Marking it read now would spend the one
            # read this session gets on a request nothing could carry.
            if force:
                _LOGGER.warning(
                    "Lockly: cannot read the access log for %s yet — it has no "
                    "hub, so it is read over MQTT, which is not connected",
                    lock.get("na") or lock.get("blename") or lock_id,
                )
            return
        # Marked before the read, not after, so an overlapping poll cannot start
        # a second one.
        self._lock_log_read.add(lock_id)
        answered = await self._poll_lock_log(lock)
        if not answered and not force and lock_id not in self._lock_log_retried:
            self._lock_log_retried.add(lock_id)
            self._lock_log_read.discard(lock_id)

    async def _poll_lock_log(self, lock: dict) -> bool:
        """Read the access log from the lock itself and surface recent records.

        Used where the cloud log is barren.  This wakes the lock, so it is only
        reached once the cloud path has been shown to be useless for that lock.

        Returns whether the lock answered.  An empty log is an answer.
        """
        lock_id = lock["ID"]
        nonce = self._nonces.get(lock_id)
        caps = self._caps_for(lock)
        # A hubless lock is read over the broker, a page at a time. senddata
        # cannot reach it at all (cod=930, #16), and the bulk read is the one
        # response too large for some links even over a hub.
        mqtt_only = self._mqtt_only(lock)
        # Log times are read in this zone, so a wrong offset here shifts every
        # record. Nothing else shows it (#10).
        _LOGGER.debug(
            "Lockly lock log: %s time zone from Lockly is %r, reading its log in %s",
            lock.get("blename") or lock_id, lock.get("tz"),
            lock_timezone(lock) or "local time",
        )

        if lock_id in self._prefer_paged_log or mqtt_only:
            records = None
        else:
            records = await api_query_lock_log(
                self._session, self.jwt, self.email, self.des3_key, lock,
                nonce=nonce, caps=caps,
            )

        if records is None:
            # The bulk read returns the whole log in one response, which some
            # locks' BLE links cannot carry — it comes back as a hub timeout or
            # a Bluetooth error.  The paged form asks for a bounded window
            # instead, so the response is small enough to get through.
            _LOGGER.debug(
                "Lockly lock log: %s %s, trying the paged query",
                lock.get("blename") or lock_id,
                "has no hub" if mqtt_only else "bulk read unavailable",
            )

            async def over_mqtt(frame_hex: str) -> str | None:
                return await self._mqtt_exchange_raw(lock, frame_hex)

            # The app's own range: the last seven days, day-aligned in the
            # lock's zone, with an explicit end. An open end is what cut the
            # read short at its first page (#16).
            start_ms, end_ms = paging_window(lock_timezone(lock))
            records = await api_query_lock_log_paged(
                self._session, self.jwt, self.email, self.des3_key, lock,
                start_ms=start_ms, end_ms=end_ms, nonce=nonce, caps=caps,
                exchange=over_mqtt if mqtt_only else None,
            )
            if records:
                # Stop paying for a bulk attempt that has already been shown to
                # fail on this lock.
                self._prefer_paged_log.add(lock_id)

        if not records:
            _LOGGER.debug(
                "Lockly lock log: %s read failed (bulk and paged)",
                lock.get("blename") or lock_id,
            )
            return records is not None

        cutoff = self._history_cutoff_ms()
        recent = [r for r in records if self._is_recent_event(r, cutoff)]
        _LOGGER.debug(
            "Lockly lock log: %s returned %d record(s), %d recent",
            lock.get("blename") or lock_id, len(records), len(recent),
        )
        if not recent:
            return True

        seen = self._seen_log_ids.setdefault(lock_id, set())
        for record in sorted(recent, key=lambda r: r.get("tm") or 0):
            # The PGD628F reports fingerprint unlocks as 11 in its own log.
            # Label even repeated records: Last Access is rebuilt on every read.
            code = record.get("co")
            record["_direct_event_type"] = (
                "fingerprint" if lock.get("mod") == "PGD628F" and code == "11" else describe_open_type(code)
            )
            if record.get("id") in seen:
                continue
            seen.add(record.get("id"))
            operator, candidates = self._resolve_operator(lock, record)
            record["operator"] = operator
            record["operator_candidates"] = candidates
            self.hass.bus.async_fire(
                "lockly_lock_event",
                {
                    "lock_id": lock_id,
                    "lock_name": lock.get("na") or lock.get("blename") or lock_id,
                    "event_type": record["_direct_event_type"],
                    "event_code": record.get("co"),
                    "user_id": str(record.get("pid") if record.get("pid") is not None else ""),
                    "user_name": operator or "",
                    "operator_candidates": candidates,
                    "timestamp": record.get("tm") or 0,
                    "event_id": record.get("id") or 0,
                    "source": "lock",
                },
            )

        if self.data and lock_id in self.data:
            latest = self._latest_access(recent)
            self.async_set_updated_data(
                {**self.data, lock_id: {**self.data[lock_id], "last_access_event": latest}}
            )
        return True

    @staticmethod
    def _latest_access(events: list[dict]) -> dict:
        """The event Last Access should show.

        Prefer the most recent one that identifies somebody.  Many carry no
        credential — auto-lock and door events — and reporting one of those as
        the last access answers a different question than the sensor is asking.
        """
        attributable = [
            e for e in events if e.get("pid") is not None or e.get("operator")
        ]
        return max(attributable or events, key=lambda e: e.get("tm") or 0)

    def _history_cutoff_ms(self) -> int:
        """Timestamp below which an access-log record is not worth surfacing."""
        lookback = timedelta(days=HISTORY_LOOKBACK_DAYS)
        return int((datetime.now(timezone.utc) - lookback).timestamp() * 1000)

    @staticmethod
    def _is_recent_event(event: dict, cutoff_ms: int) -> bool:
        """Whether an event is recent enough to surface.

        Filtering happens here rather than via the request cursor because the
        cursor does not filter reliably, and because some locks report events
        with implausible timestamps — high event ids carrying dates years in the
        past, which looks like a lock whose clock was never set. Those must not
        be presented as the most recent access.
        """
        tm = event.get("tm") or 0
        return tm >= cutoff_ms

    async def _async_poll_history(self, _now=None) -> None:
        if not self.jwt or self.des3_key is None or not self.locks:
            return
        await self._ensure_session()
        for lock in self.locks:
            lock_id = lock["ID"]
            since_ms = self._history_cursors.get(lock_id)
            if since_ms is None:
                since_ms = self._history_start_cursor()
                self._history_cursors[lock_id] = since_ms
            if lock_id in self._cloud_history_exhausted:
                # getlkhist has already proven barren for this lock; re-asking
                # returns the same dead page forever.  Reading the log from the
                # lock is NOT done here: it goes over senddata, which wakes the
                # lock and makes it beep, and this runs every few minutes.  It
                # happens once at startup and on demand instead — see
                # _maybe_read_lock_log.
                await self._maybe_read_lock_log(lock)
                continue

            result = await api_get_lock_history(
                self._session, self.jwt, self.des3_key, self.email, lock_id, since_ms
            )
            if result is None:
                _LOGGER.debug(
                    "Lockly history: %s request FAILED (cursor was %s)",
                    lock.get("blename") or lock_id, since_ms,
                )
                continue
            events, new_cursor = result
            # Logged even when empty: otherwise a lock that never returns events
            # is indistinguishable from one that was never polled.
            _LOGGER.debug(
                "Lockly history: %s returned %d event(s), cursor %s -> %s",
                lock.get("blename") or lock_id, len(events), since_ms, new_cursor,
            )
            if new_cursor > since_ms:
                self._history_cursors[lock_id] = new_cursor

            # Advance the cursor through everything, but only surface recent
            # records.  Old ones still move the sync point forward; firing them
            # would flood the bus and would make "last access" report a date
            # from years ago.
            cutoff = self._history_cutoff_ms()
            recent = [e for e in events if self._is_recent_event(e, cutoff)]
            if events and not recent:
                oldest = min(e.get("tm") or 0 for e in events)
                newest = max(e.get("tm") or 0 for e in events)
                _LOGGER.debug(
                    "Lockly history: %s — all %d event(s) older than the cutoff "
                    "(tm range %s..%s, cutoff %s); advancing the cursor",
                    lock.get("blename") or lock_id, len(events), oldest, newest, cutoff,
                )

            # Fire each event once.  A cursor that does not advance hands back
            # the same page on every poll, and a page can repeat a record, so
            # neither the cursor nor the page can be trusted to be new (#10).
            # Keys that have aged out are dropped, since the events they stand
            # for are no longer recent.
            seen = {
                key for key in self._seen_cloud_events.get(lock_id, ())
                if key[0] >= cutoff
            }
            self._seen_cloud_events[lock_id] = seen

            for event in recent:
                _LOGGER.debug("lockly history event raw: %s", event)
                # The cloud passes the "no credential" sentinel through as a
                # slot number, which showed as "Slot 65535" (#10).
                if event.get("pid") in NO_CREDENTIAL_SLOTS:
                    event["pid"] = None
                operator, candidates = self._resolve_operator(lock, event)
                # Resolution is attached to the event so the sensor and the bus
                # event agree, and so it is computed once per event.
                event["operator"] = operator
                event["operator_candidates"] = candidates
                key = (event.get("tm"), event.get("co"), event.get("id"))
                if key in seen:
                    continue
                seen.add(key)
                self.hass.bus.async_fire(
                    "lockly_lock_event",
                    {
                        "lock_id": lock_id,
                        "lock_name": lock.get("na") or lock.get("blename") or lock_id,
                        "event_type": describe_open_type(event.get("co")),
                    "event_code": event.get("co"),
                        "user_id": str(event.get("pid") if event.get("pid") is not None else ""),
                        "user_name": operator or "",
                        "operator_candidates": candidates,
                        "timestamp": event.get("tm") or 0,
                        "event_id": event.get("id") or 0,
                    },
                )
            # Update last_access_event on coordinator data so the sensor reflects it.
            # Use the event with the largest tm value (getlkhist returns oldest-first).
            # Decide whether the cloud log is worth asking again.  A cursor that
            # does not advance means we will be handed the same page forever, so
            # once that page has nothing recent in it there is nothing to gain.
            if new_cursor <= since_ms and not recent:
                self._cloud_history_exhausted.add(lock_id)
                _LOGGER.info(
                    "Lockly: %s — the cloud access log has no recent records and "
                    "its cursor does not advance; reading the log from the lock "
                    "instead",
                    lock.get("blename") or lock_id,
                )
                await self._maybe_read_lock_log(lock)

            if recent and self.data and lock_id in self.data:
                latest = self._latest_access(recent)
                updated = {
                    **self.data,
                    lock_id: {**self.data[lock_id], "last_access_event": latest},
                }
                self.async_set_updated_data(updated)

    async def async_shutdown(self) -> None:
        if self._token_renewal_cancel is not None:
            self._token_renewal_cancel()
            self._token_renewal_cancel = None
        if hasattr(self, "_mqtt_manager"):
            await self._mqtt_manager.async_shutdown()
        for cancel in self._history_cancel:
            cancel()
        self._history_cancel.clear()
        if self._session and not self._session.closed:
            await self._session.close()


# ── Service schemas ───────────────────────────────────────────────────────────

_READ_SIGNAL_SCHEMA = vol.Schema({vol.Optional("lock_id"): cv.string})
_LIST_GUESTS_SCHEMA = vol.Schema({
    vol.Required("lock_id"): cv.string,
})

_ADD_GUEST_SCHEMA = vol.Schema({
    vol.Required("lock_id"): cv.string,
    vol.Required("name"): cv.string,
    vol.Required("passcode"): vol.All(cv.string, vol.Match(r"^\d{4,8}$")),
    vol.Optional("duration_hours", default=24): vol.All(vol.Coerce(int), vol.Range(min=1, max=8760)),
    vol.Optional("start_time"): cv.datetime,
    vol.Optional("end_time"): cv.datetime,
})

_DELETE_GUEST_SCHEMA = vol.Schema({
    vol.Required("lock_id"): cv.string,
    vol.Required("user_acu_id"): vol.Coerce(int),
})


def _register_services(hass: HomeAssistant, coordinator: LocklyCoordinator) -> None:
    """Register lockly.list_guests, lockly.add_guest, lockly.delete_guest services."""

    async def handle_list_guests(call) -> None:
        lock_id = call.data["lock_id"]
        lock = coordinator._get_lock(lock_id)
        if lock is None:
            _LOGGER.error("list_guests: lock_id %s not found", lock_id)
            return
        admin_acu_id = int(lock.get("adminAcuId") or 0)
        guests = await api_list_guests(
            coordinator._session, coordinator.jwt, coordinator.des3_key,
            lock_id, admin_acu_id,
        )
        hass.bus.async_fire("lockly_guest_list", {
            "lock_id": lock_id,
            "guests": guests or [],
        })

    async def handle_add_guest(call) -> None:
        lock_id = call.data["lock_id"]
        lock = coordinator._get_lock(lock_id)
        if lock is None:
            _LOGGER.error("add_guest: lock_id %s not found", lock_id)
            return
        now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        if "start_time" in call.data and "end_time" in call.data:
            start_ms = int(call.data["start_time"].timestamp() * 1000)
            end_ms = int(call.data["end_time"].timestamp() * 1000)
        else:
            hours = call.data.get("duration_hours", 24)
            start_ms = now_ms
            end_ms = now_ms + hours * 3_600_000
        result = await api_add_guest(
            coordinator._session, coordinator.jwt, coordinator.des3_key,
            lock_id, call.data["name"], call.data["passcode"],
            start_ms, end_ms,
        )
        hass.bus.async_fire("lockly_guest_added", {
            "lock_id": lock_id,
            "success": result is not None,
            "user_acu_id": (result or {}).get("userAcuId"),
        })

    async def handle_delete_guest(call) -> None:
        lock_id = call.data["lock_id"]
        lock = coordinator._get_lock(lock_id)
        if lock is None:
            _LOGGER.error("delete_guest: lock_id %s not found", lock_id)
            return
        admin_acu_id = int(lock.get("adminAcuId") or 0)
        ok = await api_delete_guest(
            coordinator._session, coordinator.jwt, coordinator.des3_key,
            lock_id, call.data["user_acu_id"], admin_acu_id,
        )
        hass.bus.async_fire("lockly_guest_deleted", {
            "lock_id": lock_id,
            "user_acu_id": call.data["user_acu_id"],
            "success": ok,
        })

    async def handle_query_passwords(call) -> None:
        """Diagnostic: read the lock's credential list and report what it holds.

        Reports slot numbers and whether the host slot matches the cloud's copy.
        The passwords themselves are deliberately not logged or published.
        """
        lock_id = call.data["lock_id"]
        lock = coordinator._get_lock(lock_id)
        if lock is None:
            _LOGGER.error("query_passwords: lock_id %s not found", lock_id)
            return
        # Forget any cached answer so the service always re-reads the lock.
        coordinator._host_passwords.pop(lock_id, None)
        nonce = await coordinator._refresh_nonce(lock)
        host_pwd = await coordinator._resolve_host_password(lock, nonce)
        hass.bus.async_fire("lockly_passwords_queried", {
            "lock_id": lock_id,
            "lock_name": lock.get("na") or lock.get("blename") or lock_id,
            "host_slot_found": host_pwd is not None,
            "matches_cloud_hc": (
                host_pwd == str(lock.get("hc") or "") if host_pwd is not None else None
            ),
        })

    async def handle_refresh_door_state(call) -> None:
        """Request a fresh physical door-sensor reading over MQTT."""
        lock_id = call.data["lock_id"]
        door_open = await coordinator.async_refresh_door_state(lock_id)
        _LOGGER.info(
            "Lockly: on-demand door refresh for %s returned door_open=%s",
            lock_id,
            door_open,
        )
        hass.bus.async_fire("lockly_door_state_refreshed", {
            "lock_id": lock_id,
            "door_open": door_open,
        })

    async def handle_enable_native_auto_lock(call) -> None:
        """Enable the lock's own close-door-immediately locking behavior."""
        lock_id = call.data["lock_id"]
        ok = await coordinator.async_enable_native_auto_lock(lock_id)
        hass.bus.async_fire("lockly_native_auto_lock_enabled", {
            "lock_id": lock_id,
            "success": ok,
        })

    async def handle_disable_native_auto_lock(call) -> None:
        """Disable the lock's native Auto-Lock behavior."""
        lock_id = call.data["lock_id"]
        ok = await coordinator.async_disable_native_auto_lock(lock_id)
        hass.bus.async_fire(
            "lockly_native_auto_lock_disabled",
            {"lock_id": lock_id, "success": ok},
        )

    async def handle_read_access_log(call) -> None:
        """Read a lock's access log on demand.

        This is the manual counterpart to the single read at startup.  It wakes
        the lock, so the lock will beep if its BLE sound is on — which is why it
        is not on a timer.
        """
        lock_id = call.data["lock_id"]
        lock = coordinator._get_lock(lock_id)
        if lock is None:
            _LOGGER.error("read_access_log: lock_id %s not found", lock_id)
            return
        await coordinator._maybe_read_lock_log(lock, force=True)

    async def handle_read_signal(call) -> None:
        """Read radio details for every lock, or one if lock_id is given.

        Answers "why does this particular lock keep timing out" with a number
        instead of an inference from where the hub is sitting. Results land on
        the `lockly_signal` event and in the diagnostic sensors.
        """
        lock_id = call.data.get("lock_id")
        locks = coordinator.locks
        if lock_id:
            one = coordinator._get_lock(lock_id)
            if one is None:
                _LOGGER.error("read_signal: lock_id %s not found", lock_id)
                return
            locks = [one]
        for lock in locks:
            await coordinator.async_read_signal(lock)

    hass.services.async_register(
        DOMAIN,
        "refresh_door_state",
        handle_refresh_door_state,
        schema=_LIST_GUESTS_SCHEMA,
    )

    hass.services.async_register(
        DOMAIN,
        SERVICE_ENABLE_NATIVE_AUTO_LOCK,
        handle_enable_native_auto_lock,
        schema=_LIST_GUESTS_SCHEMA,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_DISABLE_NATIVE_AUTO_LOCK,
        handle_disable_native_auto_lock,
        schema=_LIST_GUESTS_SCHEMA,
    )
    hass.services.async_register(DOMAIN, "read_signal", handle_read_signal, schema=_READ_SIGNAL_SCHEMA)
    hass.services.async_register(DOMAIN, "read_access_log", handle_read_access_log, schema=_LIST_GUESTS_SCHEMA)
    hass.services.async_register(DOMAIN, "query_passwords", handle_query_passwords, schema=_LIST_GUESTS_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_LIST_GUESTS,  handle_list_guests,  schema=_LIST_GUESTS_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_ADD_GUEST,    handle_add_guest,    schema=_ADD_GUEST_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_DELETE_GUEST, handle_delete_guest, schema=_DELETE_GUEST_SCHEMA)
