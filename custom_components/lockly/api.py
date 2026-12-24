"""Lockly API — all crypto + HTTP for the Lockly cloud API."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any

import aiohttp
from Crypto.Cipher import AES, DES3
from Crypto.PublicKey import RSA
from homeassistant.util import dt as dt_util

from .capabilities import (
    _NO_PASSWORDS_ACK,
    _STR3_DIRECT,
    _STR3_HUB,
    ACTION_LOCK,
    ACTION_UNLOCK,
    CMD_QUERY_PASSWORDS,
    CMD_QUERY_STATUS,
    CMD_SET_AUTO_LOCK,
    CMD_LOCK_SETTINGS,
    CMD_PAGING_LOG_148,
    DEFAULT_CAPABILITIES,
    LITHIUM_BATTERY_TYPES,
    LOG_RECORD_CHARS_WIDE,
    PAGING_DATE_UNLIMITED,
    PAGING_LOG_RECORD_CHARS,
    PAGING_TIME_UNLIMITED,
    UNLOCK_TYPE_HOST,
    LockCapabilities,
)
from .const import (
    API_BASE,
    API_USER_AGENT,
    COMMON_BODY,
    SENDDATA_TIMEOUT,
    TOKEN_RENEW_FALLBACK_SECONDS,
    TOKEN_RENEW_MARGIN_SECONDS,
    TOKEN_RENEW_MAX_SECONDS,
    TOKEN_RENEW_MIN_SECONDS,
)

_LOGGER = logging.getLogger(__name__)


# ── Embedded RSA keys (extracted from libkey.so in Lockly APK 3.2.9) ─────────
# RSA-1024, NoPadding. Keys are DER-encoded, base64-stored.
# Re-extract if Lockly updates their APK's RSA keys.

_PUB_KEY_DER_B64 = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCZtiijnvRo5EEI0n2I7shxljMX"
    "b7mZ/FpjuS98MHGWuYYUrsiJQVgfPn29lmI/MDkhVc7oVTsg5BIyC0TUpZKTgxyF"
    "DZw08AdWKe9JZvzyGB00AGkRxcem2J64xJJ04o9FW6PDLF0gSvblZAvUdHU1YyfB"
    "7DgJhikP7lPrFNdGwwIDAQAB"
)
_PRIV_KEY_DER_B64 = (
    "MIICWwIBAAKBgQDAWboNKfQkSLGSPqN6zI9XZSrewBOdkJeOHUoFb2k1Wd2Vgdr0"
    "abwPNHBf0EF1Wzg4GlN8Q9GU5HhmOhD95UGsS8Bm0Atca3y5eK1STwbdqpNBLUk"
    "Le9vazmAczCUqdK+XzzJlQz6IKd53jJRYT9sRZZKfssvobG5L15rE/ZKWYwIDAQAB"
    "AoGAMtHCASZbdZarK6tW/+O532pAOFfhFtkT4Z1FaEg2ML1MeOq1Eaw53n6JThc0"
    "pC/0m4YBFqzIW6E9WizvPlVq0whdwS9gTytPhtEBmIfJeeqpNHcqCYgM+kLrODkp"
    "cqTTtNVSGRoTX2smJT41Za2bQ0U2RdZD251I3FMBCrKx13ECQQDmW4+M6KZmE3we"
    "8RbG8j/yu5zDkRIwDS4pYntRZJfEWfMUkcHc+rO69VcdyblGW8MsjTBtuzTvrWYH"
    "bxdLt6bJAkEA1cMWFMrhfoiB/SGtqkNXNQJeXyAQVGPKOwU+Lb4i6UBIy9pWXiQb"
    "5UUcwsomWSEkfil6vCHePjilaYsehaAtywJAfc9J4mp53swLgRapGvTZiid/IaxMo6"
    "O/L2kS8sweu2VpBjXpDFh76sLt1l4C63NYcC+YYIXbDn/EdpDsxzTBSQJAO8YfqJ"
    "TK1W0qnDQMse2+tw4Aga0fo9l7tWFT78qZTIwzTv2w5QZH3qai0j1g18+Susyyi2"
    "UVFmUUrBzA3jDaXQJAdQgL6YM1bfzmGxr1AwyvVRWyraazdIchcbml/6WGkC/Ic+"
    "5fsJErwHepUIDZVuai32KINOl1HsazhUbzIyITJg=="
)

_PUB_KEY_OBJ = None
_PRIV_KEY_OBJ = None


def _get_pub_key():
    global _PUB_KEY_OBJ
    if _PUB_KEY_OBJ is None:
        der = base64.b64decode(_PUB_KEY_DER_B64)
        _PUB_KEY_OBJ = RSA.import_key(der)
    return _PUB_KEY_OBJ


def _get_priv_key():
    global _PRIV_KEY_OBJ
    if _PRIV_KEY_OBJ is None:
        der = base64.b64decode(_PRIV_KEY_DER_B64)
        _PRIV_KEY_OBJ = RSA.import_key(der)
    return _PRIV_KEY_OBJ


# ── RSA NoPadding crypto ───────────────────────────────────────────────────────

def rsa_encrypt_para(json_str: str) -> str:
    """RSA-1024 NoPadding encrypt for API para field."""
    pub = _get_pub_key()
    msg = json_str.encode("utf-8")
    key_size = (pub.n.bit_length() + 7) // 8
    padded = b"\x00" * (key_size - len(msg)) + msg
    c = pow(int.from_bytes(padded, "big"), pub.e, pub.n)
    return base64.b64encode(c.to_bytes(key_size, "big")).decode("ascii")


def rsa_decrypt_key(key_b64: str) -> str:
    """RSA-1024 NoPadding decrypt server key field → 32-char ASCII string."""
    priv = _get_priv_key()
    ct = base64.b64decode(key_b64 + "==")
    m = pow(int.from_bytes(ct, "big"), priv.d, priv.n)
    pt = m.to_bytes((priv.n.bit_length() + 7) // 8, "big")
    return pt.lstrip(b"\x00").decode("ascii")


# ── DES3 crypto ───────────────────────────────────────────────────────────────

def des3_key_from_server_key(server_key_str: str) -> bytes:
    """base64-decode the 32-char server key → 24-byte DES3 key."""
    return base64.b64decode(server_key_str)[:24]


def des3_encrypt(des3_key: bytes, plaintext: str) -> str:
    """DES3/ECB encrypt with PKCS7 padding → base64 output."""
    data = plaintext.encode("utf-8")
    pad_len = 8 - (len(data) % 8)
    data += bytes([pad_len] * pad_len)
    return base64.b64encode(DES3.new(des3_key, DES3.MODE_ECB).encrypt(data)).decode("ascii")


def des3_decrypt(des3_key: bytes, b64_data: str) -> bytes:
    """DES3/ECB decrypt base64 ciphertext → bytes (PKCS7 stripped)."""
    ct = base64.b64decode(b64_data + "==")
    pt = DES3.new(des3_key, DES3.MODE_ECB).decrypt(ct)
    pad = pt[-1]
    if 1 <= pad <= 8 and all(b == pad for b in pt[-pad:]):
        pt = pt[:-pad]
    return pt


# ── BLE crypto helpers ────────────────────────────────────────────────────────

def derive_aes_key(master_code: str, uuid: str) -> bytes:
    """DataUtils.m86653h: 16-byte AES key from masterCode + device UUID."""
    expanded_hex = "".join("0" + c for c in str(master_code))
    mc_bytes = bytes.fromhex(expanded_hex)
    uuid_bytes = bytes.fromhex(uuid)
    result = bytearray(16)
    mc_len = len(str(master_code))
    for i in range(mc_len):
        result[i] = uuid_bytes[i % len(uuid_bytes)] ^ mc_bytes[i]
    for i in range(8, 12):
        result[i] = uuid_bytes[i] ^ mc_bytes[i - 8]
    for i in range(12, 16):
        result[i] = uuid_bytes[i - 12]
    return bytes(result)


def encrypt_master_code(master_code: str, uuid: str) -> str:
    """HexUtils.m86806g: XOR digit-bytes of masterCode with UUID bytes → hex."""
    mc_bytes = bytes([int(c) for c in str(master_code)])
    uuid_bytes = bytes.fromhex(uuid)
    return bytes([mc_bytes[i] ^ uuid_bytes[i % len(uuid_bytes)] for i in range(len(mc_bytes))]).hex().upper()


_CRC8_LUT = [0, 49, 98, 83, 196, 245, 166, 151, 185, 136, 219, 234, 125, 76, 31, 46]


def crc8_lockly(data: bytes) -> int:
    crc = 0
    for byte in data:
        s4 = ((crc << 4) & 0xFF) ^ _CRC8_LUT[(crc >> 4) ^ (byte >> 4)]
        crc = ((s4 << 4) & 0xFF) ^ _CRC8_LUT[(s4 >> 4) ^ (byte & 0x0F)]
    return crc & 0xFF


def build_ble_frame(payload: bytes, type_byte: int) -> bytes:
    HEAD = bytes([0xA1, 0xB2, 0xC3, 0xD4])
    total_len = len(payload) + 8
    frame_no_crc = HEAD + bytes([total_len % 256, total_len // 256]) + payload + bytes([type_byte])
    return frame_no_crc + bytes([crc8_lockly(frame_no_crc)])


def _assemble_fields(*fields: str) -> str:
    """Port of HexUtils.m86802c field concatenation.

    Each non-empty field is appended verbatim, except single-character fields,
    which are left-padded to two ("2" -> "02").  Empty fields are skipped
    entirely (TextUtils.isEmpty in the app) — that is how an absent nonce drops
    out of the frame rather than becoming "00".
    """
    out: list[str] = []
    for field in fields:
        if not field:
            continue
        out.append("0" + field if len(field) == 1 else field)
    return "".join(out)


def _aes_wrap(raw_hex: str, aes_key: bytes, encrypt_type: int = 0x5) -> str:
    """Zero-pad to a 16-byte boundary, AES-ECB encrypt, wrap in a BLE frame.

    The frame's type byte holds the zero-padding length in its high nibble
    (AESBean.getZeroPadding) and the command's encryption type in its low —
    DataUtils.m assembles it as ``toHexString(zeroPadding.length() / 2) +
    toHexString(encryptType)``.

    5 is AES-128/ECB, which is what getEncryptType() returns for a host on every
    command this integration builds.  NewUnlockCmd's 0x52 branch overrides it;
    see LockCapabilities.encrypt_type.
    """
    remainder = (len(raw_hex) // 2) % 16
    padding = "" if remainder == 0 else "00" * (16 - remainder)
    encrypted = AES.new(aes_key, AES.MODE_ECB).encrypt(bytes.fromhex(raw_hex + padding))
    type_byte = ((len(padding) // 2) << 4) | (encrypt_type & 0xF)
    return build_ble_frame(encrypted, type_byte).hex().upper()


def _expand_digits(value: str) -> str:
    """HexUtils.m86803d: prepend "0" to each character ("980798" -> "090800070908")."""
    return "".join("0" + c for c in str(value)) if value else ""


def _timestamp_hex() -> str:
    """DataUtils.m86660o: current local time as packed yyMMddHHmmss (6 bytes)."""
    time_str = datetime.now().strftime("%y%m%d%H%M%S")
    return "".join(f"{int(time_str[i:i+2]):02x}" for i in range(0, 12, 2))


def _epoch_ms_hex() -> str:
    """DataUtils.p: the epoch millisecond count, 8 bytes little-endian.

    ``p(long)`` is ``d(H(j))``: H writes the long into an 8-byte ByteBuffer and
    then reverses the array, and d hexes it.  This is a different encoding from
    _timestamp_hex above, and twice as wide — a 0x52 command built with the
    packed form is four hex characters short and the lock reads every field
    after it at the wrong offset.
    """
    return int(datetime.now().timestamp() * 1000).to_bytes(8, "little").hex().upper()


def build_query_status_cmd(master_code: str, uuid: str) -> str:
    """Build QueryLockStatus BLE command hex string for senddata 'cmd' field."""
    enc_mc = encrypt_master_code(master_code, uuid)
    raw = _assemble_fields(
        CMD_QUERY_STATUS,
        f"{len(enc_mc) // 2:d}",
        enc_mc,
        _timestamp_hex(),
        _STR3_HUB,
    )
    return _aes_wrap(raw, derive_aes_key(master_code, uuid))



def build_query_lock_settings_cmd(master_code: str, uuid: str, nonce: str) -> str:
    """Build LockSettingsCmd query (0x19 with the app's 0x80 query sentinel)."""
    enc_mc = encrypt_master_code(master_code, uuid)
    raw = _assemble_fields(
        CMD_LOCK_SETTINGS, "1", f"{len(enc_mc) // 2:d}", enc_mc, "80", nonce
    )
    return _aes_wrap(raw, derive_aes_key(master_code, uuid))


def build_set_auto_lock_cmd(
    master_code: str,
    uuid: str,
    auto_lock_time: int,
    check_door_sensor: bool,
    nonce: str,
    *,
    include_check_door_sensor: bool = True,
) -> str:
    """Build SetAutoLockCmd (0x12), whose time field is unsigned LE16."""
    if not 0 <= auto_lock_time <= 0xFFFF:
        raise ValueError("auto_lock_time must be between 0 and 65535")
    enc_mc = encrypt_master_code(master_code, uuid)
    fields = [
        CMD_SET_AUTO_LOCK,
        f"{len(enc_mc) // 2:d}",
        enc_mc,
        auto_lock_time.to_bytes(2, "little").hex(),
    ]
    if include_check_door_sensor:
        fields.append("1" if check_door_sensor else "0")
    fields.append(nonce)
    return _aes_wrap(_assemble_fields(*fields), derive_aes_key(master_code, uuid))


def build_set_lock_settings_cmd(
    master_code: str, uuid: str, settings_byte: int, nonce: str
) -> str:
    """Build LockSettingsCmd write (0x19), preserving the caller's settings byte."""
    if not 0 <= settings_byte <= 0xFF:
        raise ValueError("settings_byte must be between 0x00 and 0xFF")
    enc_mc = encrypt_master_code(master_code, uuid)
    raw = _assemble_fields(
        CMD_LOCK_SETTINGS,
        "1",
        f"{len(enc_mc) // 2:d}",
        enc_mc,
        f"{settings_byte:02x}",
        nonce,
    )
    return _aes_wrap(raw, derive_aes_key(master_code, uuid), encrypt_type=0x05)


def set_auto_lock_in_settings(settings_byte: int, enabled: bool) -> int:
    """Set Auto-Lock bit 3 using LockSettingBean.getOtherSettingsHex semantics."""
    if not 0 <= settings_byte <= 0xFF:
        raise ValueError("settings_byte must be between 0x00 and 0xFF")
    low = settings_byte & 0x07
    return low | (0x08 if enabled else 0x00)


def enable_auto_lock_in_settings(settings_byte: int) -> int:
    """Enable the physical Auto-Lock switch."""
    return set_auto_lock_in_settings(settings_byte, True)


def disable_auto_lock_in_settings(settings_byte: int) -> int:
    """Disable the physical Auto-Lock switch."""
    return set_auto_lock_in_settings(settings_byte, False)

def _build_cmd_hex(
    master_code: str,
    uuid: str,
    lock_pwd: str = "",
    *,
    caps: LockCapabilities,
    action: str = ACTION_UNLOCK,
    nonce: str | None = None,
    via_hub: bool = True,
    unlock_type: str = UNLOCK_TYPE_HOST,
) -> str:
    """Build an AES-encrypted lock/unlock BLE command frame.

    Field order is NewUnlockCmd.getData -> HexUtils.m86802c:

        cmd + mc_len + enc_mc + unlock_type + pwd + slot + action + str3 + tail

    - ``lock_pwd`` is the lock's "hc" field (BluetoothBean.getLockPwd()), digit
      expanded by HexUtils.m86803d.  The lock NACKs a command that omits it.
    - ``via_hub`` selects str3: getDataForHub passes "1", getDataForBluetooth and
      getDataForNetwork pass "0".  Every cloud senddata command is relayed by a
      hub, so this is "01" — sending "00" here is what made unlock fail before.
    - the slot field is one byte on the 0x22 path (DataUtils.m86645J of pwdId)
      and two, little-endian, on 0x52, where getUserId() runs both of its
      branches through getCmdLenString.  See LockCapabilities.wide_slot_field.
    - the trailing field is the 8-byte value from the lock's last status ACK
      (QueryLockStatusCmd stores data[38:54] as ble_aes_random_numbers_1062),
      except on hardware whose isSupportTimestamp() is true, where the app sends
      the phone's own clock instead and never the stored value.  When neither is
      available the field is omitted, matching the app before it has ever seen a
      status response.
    """
    enc_mc = encrypt_master_code(master_code, uuid)
    slot = (
        caps.slot_id.to_bytes(2, "little").hex()
        if caps.wide_slot_field
        else f"{caps.slot_id:x}"
    )
    tail = _epoch_ms_hex() if caps.supports_timestamp else (nonce or "").upper()
    raw = _assemble_fields(
        caps.cmd_code,
        f"{len(enc_mc) // 2:d}",
        enc_mc,
        unlock_type,
        _expand_digits(lock_pwd),
        slot,
        action,
        _STR3_HUB if via_hub else _STR3_DIRECT,
        tail,
    )
    return _aes_wrap(raw, derive_aes_key(master_code, uuid), caps.encrypt_type)


def build_unlock_cmd(
    master_code: str,
    uuid: str,
    lock_pwd: str = "",
    nonce: str | None = None,
    *,
    caps: LockCapabilities | None = None,
) -> str:
    """Build a NewUnlock BLE command frame for a hub-relayed unlock.

    lock_pwd must be the "hc" field from BackupLockBean (getLockPwd()); omitting
    it causes a silent NACK from the lock.
    """
    return _build_cmd_hex(
        master_code,
        uuid,
        lock_pwd,
        caps=caps or DEFAULT_CAPABILITIES,
        action=ACTION_UNLOCK,
        nonce=nonce,
    )


def build_lock_cmd(
    master_code: str,
    uuid: str,
    lock_pwd: str = "",
    nonce: str | None = None,
    *,
    caps: LockCapabilities | None = None,
) -> str:
    """Build a NewLock BLE command frame.

    NewLockCmd reuses NewUnlockCmd's builder (NewLockCmd.execute calls
    newUnlockCmd.getDataForHub); only the action field and the API directive
    differ from unlock.
    """
    return _build_cmd_hex(
        master_code,
        uuid,
        lock_pwd,
        caps=caps or DEFAULT_CAPABILITIES,
        action=ACTION_LOCK,
        nonce=nonce,
    )


def build_query_pwd_cmd(
    master_code: str,
    uuid: str,
    position: int = 0,
    nonce: str | None = None,
) -> str:
    """Build a QueryPwd147 (0x93) frame — reads the lock's credential list.

    QueryPwd147Cmd.getData assembles: cmd + mc_len + enc_mc + position + nonce.
    It always uses the stored nonce, not the timestamp branch.

    On a lock that is not shared via tenant access, getTenantAccessAESKey /
    getTenantAccessEncryptMasterCode / getTenantAccessEncryptType all fall back
    to the ordinary host derivations, so this reuses the same key and enc_mc as
    every other command.

    The response is paginated; ``position`` is the page index.
    """
    enc_mc = encrypt_master_code(master_code, uuid)
    raw = _assemble_fields(
        CMD_QUERY_PASSWORDS,
        f"{len(enc_mc) // 2:d}",
        enc_mc,
        f"{position:x}",
        (nonce or "").upper(),
    )
    return _aes_wrap(raw, derive_aes_key(master_code, uuid))


def _decode_pwd_digits(hex_str: str) -> str:
    """Reverse HexUtils.m86803d — Cmd.getEvenString keeps every second character.

    "090800070908" -> "980798"
    """
    return hex_str[1::2]


def parse_pwd_list_ack(
    ack_hex: str,
    master_code: str,
    uuid: str,
    five_hundred_group: bool = False,
) -> dict[str, Any] | None:
    """Parse a QueryPwd147 (0x93) response into credential entries.

    Decrypted layout (QueryPwd147Cmd.parseCmd):

        [0:2]  status — "00" is success
        [2:4]  total pages
        [4:6]  current page
        [6:8]  total credentials
        [8:10] credentials in this page
        [10:]  entries, parsed by QueryPwdCmd.parseData

    Each entry (QueryPwdCmd.parseData):

        user_type(1B) | pwd_size(1B) | password(pwd_size B) | pwd_id(1B)

    followed by a 20-character schedule block, except when pwd_id is 0 — the
    host credential carries no schedule.  ``pwd_id == 0`` is the host password:
    QueryPwdUtil picks exactly that entry as the lock password.
    """
    h = ack_hex.upper()
    if h.lower() == _NO_PASSWORDS_ACK:
        return {"status_ok": True, "entries": [], "is_end": True, "total": 0}
    try:
        payload = bytes.fromhex(h[16:-2])
        if len(payload) == 0 or len(payload) % 16 != 0:
            code = h[16:18]
            _LOGGER.debug(
                "query passwords rejected: %s — %s", code, describe_ble_error(code)
            )
            return None
        d = AES.new(derive_aes_key(master_code, uuid), AES.MODE_ECB).decrypt(payload).hex()
        if len(d) < 10 or d[0:2] != "00":
            _LOGGER.debug("query passwords: status %s", d[0:2] if d else "(empty)")
            return None

        total_pages = int(d[2:4], 16)
        cur_page = int(d[4:6], 16)
        result: dict[str, Any] = {
            "status_ok": True,
            "total_pages": total_pages,
            "cur_page": cur_page,
            "total": int(d[6:8], 16),
            "page_count": int(d[8:10], 16),
            "is_end": cur_page >= total_pages,
            "entries": [],
        }

        rest = d[10:]
        # parseData loops while at least 20 characters remain, but the block is
        # zero-padded to the AES boundary and 10+ bytes of padding would parse as
        # a bogus slot-0 entry.  The page's own credential count bounds it.
        page_count = result["page_count"]
        while len(rest) >= 20 and len(result["entries"]) < page_count:
            user_type = int(rest[0:2], 16)
            pwd_size = int(rest[2:4], 16)
            pwd_end = 4 + pwd_size * 2
            id_end = pwd_end + (4 if five_hundred_group else 2)
            if id_end > len(rest):
                # The declared field widths run past the decrypted block, so the
                # layout does not match what we model for this lock type.  The
                # entries already read cannot be trusted either, so abandon the
                # whole frame and let the caller fall back to the cloud
                # host-password copy: handing back a misaligned slot would build
                # an unlock frame the lock rejects, which is worse than not
                # reading it at all.  Seen on PGD728FN, whose credential layout
                # differs from the PGD628FN this parser was derived on.  Debug,
                # not an exception, because it is an expected model difference
                # rather than a code fault.
                _LOGGER.debug(
                    "Lockly: credential frame for %s overran at entry %d; layout "
                    "not modelled for this lock, using the cloud password instead",
                    uuid, len(result["entries"]),
                )
                return None
            password = _decode_pwd_digits(rest[4:pwd_end])
            pwd_id = int(rest[pwd_end:id_end], 16)
            result["entries"].append(
                {"user_type": user_type, "pwd_id": pwd_id, "password": password}
            )
            # QueryPwdCmd.parseData skips the 10-byte schedule block when the
            # credential is the host (pwd_id 0) or user_type is 2.  Getting this
            # wrong consumes bytes belonging to the next entry and misaligns
            # every credential after it.
            has_schedule = pwd_id != 0 and user_type != 2
            rest = rest[id_end + 20:] if has_schedule else rest[id_end:]
        return result
    except Exception:
        _LOGGER.exception("Failed to parse password list ACK: %s", ack_hex[:60])
        return None



def parse_lock_settings_ack(ack_hex: str, master_code: str, uuid: str) -> dict[str, Any]:
    """Parse a 0x19 settings-query ACK and expose the physical switch byte."""
    h = ack_hex.upper()
    try:
        payload = bytes.fromhex(h[18:-2])
        if not payload or len(payload) % 16:
            return {}
        d = AES.new(derive_aes_key(master_code, uuid), AES.MODE_ECB).decrypt(payload).hex()
        if len(d) < 2:
            return {}
        settings = int(d[0:2], 16)
        return {
            "lock_settings_byte": settings,
            "pin_crazy": bool(settings & 0x01),
            "key_tone": bool(settings & 0x02),
            "alarm_mode_switch": bool(settings & 0x04),
            "auto_lock_switch": bool(settings & 0x08),
            "alarm_status": bool(settings & 0x10),
        }
    except Exception:
        _LOGGER.exception("Failed to parse lock-settings ACK: %s", ack_hex[:60])
        return {}


def parse_set_auto_lock_ack(ack_hex: str, master_code: str, uuid: str) -> bool:
    """Return True when SetAutoLockCmd (0x12) reports success (status byte 0)."""
    h = ack_hex.upper()
    try:
        payload = bytes.fromhex(h[16:-2])
        if not payload or len(payload) % 16:
            return False
        d = AES.new(derive_aes_key(master_code, uuid), AES.MODE_ECB).decrypt(payload)
        return bool(d) and d[0] == 0
    except Exception:
        _LOGGER.exception("Failed to parse set-auto-lock ACK: %s", ack_hex[:60])
        return False


def parse_set_lock_settings_ack(
    ack_hex: str, master_code: str, uuid: str, requested_settings: int
) -> bool:
    """Return True when a 0x19 write echoes the requested settings byte."""
    h = ack_hex.upper()
    try:
        payload = bytes.fromhex(h[18:-2])
        if not payload or len(payload) % 16:
            return False
        d = AES.new(derive_aes_key(master_code, uuid), AES.MODE_ECB).decrypt(payload)
        return bool(d) and d[0] == requested_settings
    except Exception:
        _LOGGER.exception("Failed to parse set-lock-settings ACK: %s", ack_hex[:60])
        return False

def parse_ack(ack_hex: str, master_code: str, uuid: str) -> dict[str, Any]:
    """Parse ACK field from senddata response.

    Response BLE frame: HEAD(4)+LEN(2)+CMD_TYPE(2)+AES_PAYLOAD(32)+CRC(1) = 41 bytes
    AES payload = ack_hex[16:-2]
    """
    h = ack_hex.upper()
    payload_hex = h[16:-2]
    aes_key = derive_aes_key(master_code, uuid)

    try:
        payload = bytes.fromhex(payload_hex)
        if len(payload) % 16 != 0:
            # A misaligned payload is not a truncated status frame — it is the
            # lock answering with a bare error byte instead.  Name the error and
            # log it loudly: this is the only signal that a status query was
            # refused rather than lost, and reporting it as a byte count at
            # DEBUG once hid a lock sitting stateless for hours.
            err = h[16:18]
            _LOGGER.warning(
                "Lock returned error 0x%s instead of status: %s",
                err, describe_ble_error(err),
            )
            return {}
        # Keep the full decrypted hex: trailing 0x00 bytes are meaningful padding
        # for the fixed field offsets below, and stripping them truncates the
        # lock type and nonce fields near the end of the block.
        d = AES.new(aes_key, AES.MODE_ECB).decrypt(payload).hex()

        if len(d) < 10:
            _LOGGER.warning("Decrypted ACK too short: %s", d)
            return {}

        status_byte = int(d[8:10], 16)
        # Every bit, labelled, so the assignment can be checked against known
        # hardware instead of trusted.  bit0 is the least significant.
        _LOGGER.debug(
            "status byte 0x%02X = %s  (bit0=%d bit1=%d bit2=%d bit3=%d "
            "bit4=%d bit5=%d bit6=%d bit7=%d)",
            status_byte, format(status_byte, "08b"),
            *[(status_byte >> n) & 1 for n in range(8)],
        )
        result: dict[str, Any] = {
            "status_byte": status_byte,
            "firmware_version": d[0:8],
            "is_locked": not bool((status_byte >> 1) & 1),
            "battery_invalid": bool((status_byte >> 4) & 1),
            # Bit 0 is the door circuit, confirmed by watching it change: a
            # sensor-equipped lock read 0 with its door shut and 1 with the same
            # door open.  A closed door completes the circuit, an open door
            # breaks it, and a lock with no sensor fitted is an open circuit
            # permanently — which is why every sensorless lock here reads 1.
            #
            # That single meaning explains all five observations, and it means
            # sensor PRESENCE cannot be read from this byte: "1" is ambiguous
            # between "door open" and "no sensor".  Two earlier readings of this
            # bit — as sensor-connected, then as its inverse — were both wrong,
            # each fitted to samples that happened to have every sensor-equipped
            # door shut.
            "door_sensor_open": bool(status_byte & 1),
        }
        # The lock type sits near the end of the block, but it decides how the
        # battery bytes near the start are read, so it is looked at first.
        lock_type = int(d[36:38], 16) if len(d) >= 38 else None
        if lock_type in LITHIUM_BATTERY_TYPES:
            # A rechargeable pack: byte 7 is the lock's own percentage, and
            # byte 8 reading F1 means the lock wants it re-checked, so there is
            # no figure yet. QueryLockStatusCmd reads exactly that and no
            # voltage at all. Reading these bytes as voltages is what put
            # 653.76 V on a PGK728WRHK (#10), which the AA curve clamped to 100 %.
            if len(d) >= 18 and d[16:18] != "f1":
                pct = int(d[14:16], 16)
                if 0 <= pct <= 100:
                    result["battery_percent"] = pct
            _LOGGER.debug(
                "lithium battery bytes %s (byte 7 = %d)",
                d[10:18], int(d[14:16], 16) if len(d) >= 16 else -1,
            )
        else:
            if len(d) >= 14:
                result["wakeup_voltage"] = int(d[10:12], 16) + int(d[12:14], 16) * 256
            if len(d) >= 18:
                result["start_voltage"] = int(d[14:16], 16) + int(d[16:18], 16) * 256
        if len(d) >= 36:
            result["auto_unlock_delay_s"] = int(d[32:34], 16) + int(d[34:36], 16) * 256
        if lock_type is not None:
            # QueryLockStatusCmd: lockType = m86670y(data[36:38]) — a plain byte.
            # Selects the command format for subsequent lock/unlock frames.
            result["lock_type"] = lock_type
        if len(d) >= 54:
            # QueryLockStatusCmd stores data[38:54] as ble_aes_random_numbers_1062,
            # keyed by lock uuid, and replays it as the nonce in the next command.
            result["ble_nonce"] = d[38:54].upper()
        if len(d) >= 62:
            result["ble_module_version"] = d[54:62]
        return result
    except Exception:
        _LOGGER.exception("Failed to parse ACK: %s", ack_hex[:60])
        return {}


# ── Cached status bit masks (HubCacheStatusData) ─────────────────────────────
# bit 0 (=1)   LOCK_STATUS_BIT  : 0=locked, 1=unlocked
# bit 1 (=2)   HAS_WIRED_DS_BIT : wired door sensor present
# bit 2 (=4)   WIRED_DS_STATUS  : wired door sensor open
# bit 3 (=8)   HAS_RF_DS_BIT    : RF door sensor present
# bit 4 (=16)  RF_DS_STATUS     : RF door sensor open
# bit 7 (=128) LOW_BAT_BIT      : low battery


def parse_cached_status(sts: int) -> dict[str, Any]:
    """Parse the `sts` integer from lock/cachedstatus/get response."""
    wired = bool(sts & 2)
    rf = bool(sts & 8)
    if wired:
        door_open: bool | None = bool(sts & 4)
    elif rf:
        door_open = bool(sts & 16)
    else:
        door_open = None
    return {
        "is_locked": not bool(sts & 1),
        "low_battery": bool(sts & 128),
        "door_sensor_open": door_open,
        "wired_door_sensor_connected": wired,
        "rf_door_sensor_connected": rf,
        "secure_lock_mode": bool(sts & 64),
    }


# ── Error codes ───────────────────────────────────────────────────────────────

_COD_MEANINGS = {
    "200": "OK",
    "900": "hub system error, or hub firmware predates this endpoint",
    "901": "lock not found for this account",
    "909": "request could not be parsed (para not DES3-encrypted?)",
    "910": "para not encrypted",
    "920": "endpoint rejected the request",
    "930": "hub/Secure LINK not associated with this lock — check the lock is "
           "bound to a hub in the Lockly app. A WiFi-native lock with no hub "
           "always gets this from senddata; it is expected, and commands for "
           "those locks go over the MQTT transport instead",
    "931": "Secure LINK already bound to another account",
    "932": "Secure LINK does not exist",
    "938": "ID format error",
    "408": "cloud timed out relaying the request — transient, retry",
    "942": "hub timed out relaying to the lock (out of BLE range?) — transient",
    "943": "hub offline",
    "990": "general server error",
}


def describe_cod(cod: str) -> str:
    """Human-readable meaning for a Lockly API response code."""
    return _COD_MEANINGS.get(str(cod), "unknown code")


def sha256_hex(password: str) -> str:
    """SHA256Util.m87491b: SHA-256 of password string → lowercase hex."""
    return hashlib.sha256(password.encode()).hexdigest()


def _headers(jwt: str | None = None) -> dict:
    h = {
        "Content-Type": "application/json; charset=UTF-8",
        "User-Agent": API_USER_AGENT,
        "Accept-Encoding": "gzip",
    }
    if jwt:
        h["Authorization"] = f"Bearer {jwt}"
    return h


def jwt_expiry(jwt: str | None) -> float | None:
    """The token's ``exp`` claim in epoch seconds, or None if it cannot be read.

    Read without checking the signature. It only decides when to log in again,
    and a wrong answer costs one renewal that is early or late, not access.
    """
    try:
        claims = jwt.split(".")[1]
        claims += "=" * (-len(claims) % 4)
        exp = json.loads(base64.urlsafe_b64decode(claims)).get("exp")
        return float(exp) if exp else None
    except Exception:  # noqa: BLE001 - any malformed token means "unknown"
        return None


def token_renewal_delay(jwt: str | None, now: float) -> float:
    """Seconds until the login token should be renewed.

    An hour ahead of the token's own expiry, held between half an hour and 23
    hours. A token whose expiry cannot be read is renewed after 12 hours, half
    the lifetime every token seen so far has had.
    """
    exp = jwt_expiry(jwt)
    if exp is None:
        return float(TOKEN_RENEW_FALLBACK_SECONDS)
    return float(min(
        TOKEN_RENEW_MAX_SECONDS,
        max(TOKEN_RENEW_MIN_SECONDS, exp - now - TOKEN_RENEW_MARGIN_SECONDS),
    ))


# ── HTTP API calls ─────────────────────────────────────────────────────────────

async def api_login(session: aiohttp.ClientSession, email: str, password: str) -> str | None:
    """Login and return JWT token, or None on failure.

    Password is SHA-256 hashed before sending (per LoginActivity line 587).
    JWT returned in HTTP response Authorization header (TokenRenewInterceptor).
    """
    req_json = json.dumps({"acct": email, "pw": sha256_hex(password)}, separators=(",", ":"))
    para = rsa_encrypt_para(req_json)
    try:
        async with session.post(
            API_BASE + "login",
            json={**COMMON_BODY, "para": para},
            headers=_headers(),
        ) as resp:
            body = await resp.json(content_type=None)
            if str(body.get("cod")) != "200":
                _LOGGER.error("Login failed: cod=%s", body.get("cod"))
                return None
            jwt = resp.headers.get("Authorization", "")
            if jwt.startswith("Bearer "):
                jwt = jwt[7:]
            if not jwt:
                _LOGGER.error("Login succeeded but no JWT in response headers")
                return None
            return jwt
    except Exception:
        _LOGGER.exception("Login request failed")
        return None


async def api_get_devices(
    session: aiohttp.ClientSession, jwt: str, email: str
) -> tuple[list[dict], bytes | None]:
    """Fetch device list and DES3 key via qrylknew.

    Returns (locks_list, des3_key_bytes) or ([], None) on failure.
    """
    req_json = json.dumps({"acct": email}, separators=(",", ":"))
    para = rsa_encrypt_para(req_json)
    try:
        async with session.post(
            API_BASE + "qrylknew",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
        ) as resp:
            body = await resp.json(content_type=None)
            if str(body.get("cod")) != "200":
                _LOGGER.error("qrylknew failed: cod=%s", body.get("cod"))
                return [], None

            server_key_str = rsa_decrypt_key(body["key"])
            des3_key = des3_key_from_server_key(server_key_str)

            locks = []
            for dl_entry in body.get("dl", []):
                try:
                    pt = des3_decrypt(des3_key, dl_entry)
                    lock = json.loads(pt.rstrip(b"\x00"))
                    locks.append(lock)
                except Exception:
                    _LOGGER.exception("Failed to decrypt lock entry")

            return locks, des3_key
    except Exception:
        _LOGGER.exception("qrylknew request failed")
        return [], None


async def api_cached_status(
    session: aiohttp.ClientSession,
    jwt: str,
    des3_key: bytes,
    email: str,
    lock: dict,
) -> dict[str, Any] | None:
    """Query lock status from the server cache — NO physical device contact, NO beep.

    POST lock/cachedstatus/get  →  {"data": {"addr": "...", "sts": <int>, "time": <long>}}
    Status bits parsed via parse_cached_status().

    Parameters are DES3-encrypted in the 'para' field, matching the pattern used by
    all other post-auth endpoints (senddata, getstatus, etc.).
    """
    lock_id = lock["ID"]
    req = {"acct": email, "dv": lock_id, "hubid": lock.get("hubid", "")}
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "lock/cachedstatus/get",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
        ) as resp:
            body = await resp.json(content_type=None)
            cod = str(body.get("cod"))
            if cod != "200":
                # Logged at the same level as the senddata failure below: when
                # this is silent, user reports quote only the senddata line and
                # understate how much is actually failing.
                _LOGGER.warning(
                    "cachedstatus failed: cod=%s lock=%s hubid=%s (%s)",
                    cod, lock_id, lock.get("hubid") or "(empty)", describe_cod(cod),
                )
                return None
            data = body.get("data") or {}
            sts = data.get("sts")
            if sts is None:
                _LOGGER.warning("cachedstatus: no 'sts' in data for lock %s", lock_id)
                return None
            return {**parse_cached_status(int(sts)), "cache_time": data.get("time")}
    except Exception:
        _LOGGER.exception("cachedstatus request failed for lock %s", lock_id)
        return None


async def api_query_lock_status(
    session: aiohttp.ClientSession,
    jwt: str,
    email: str,
    des3_key: bytes,
    lock: dict,
    quiet: bool = False,
) -> dict[str, Any] | None:
    """Query lock status via senddata. Returns parsed status dict or None.

    ``quiet`` logs a failure at DEBUG instead of WARNING. The coordinator's
    background re-probe of a lock it has already given up on passes it: that
    probe is meant to be silent on failure (AGENTS.md invariant 6), and the
    warning here fired every 30 minutes per lock for as long as a hub stayed
    unreachable - ~50 lines a day each, for a condition already reported once.
    """
    log_failure = _LOGGER.debug if quiet else _LOGGER.warning
    mc = str(lock["mc"])
    uuid = lock["ID"]
    cmd_hex = build_query_status_cmd(mc, uuid)

    req = {
        "acct": email,
        "hubid": lock.get("hubid", ""),
        "dv": lock["ID"],
        "cmd": cmd_hex,
        "mdna": lock.get("iotdm", ""),
    }
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "senddata",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
            timeout=aiohttp.ClientTimeout(total=SENDDATA_TIMEOUT),
        ) as resp:
            body = await resp.json(content_type=None)
            cod = str(body.get("cod"))
            if cod != "200" or "ACK" not in body:
                log_failure(
                    "senddata status query failed: cod=%s lock=%s hubid=%s (%s)",
                    cod, lock.get("blename"), lock.get("hubid") or "(empty)",
                    describe_cod(cod),
                )
                return None
            parsed = parse_ack(body["ACK"], mc, uuid)
            if parsed:
                # Named so the bit assignment can be checked per lock against
                # hardware that is known to have or not have a door sensor.
                _LOGGER.debug(
                    "status: lock=%s status_byte=0x%02X (%s) wired_ds=%s "
                    "ds_open=%s locked=%s",
                    lock.get("blename") or uuid,
                    parsed.get("status_byte", 0),
                    format(parsed.get("status_byte", 0), "08b"),
                    parsed.get("wired_door_sensor_connected"),
                    parsed.get("door_sensor_open"),
                    parsed.get("is_locked"),
                )
            if parsed and "battery_invalid" in parsed:
                parsed.setdefault("low_battery", parsed["battery_invalid"])
            return parsed
    except Exception:
        if quiet:
            _LOGGER.debug(
                "senddata request failed for lock %s", lock.get("blename"), exc_info=True
            )
        else:
            _LOGGER.exception("senddata request failed for lock %s", lock.get("blename"))
        return None


# Lock-side error codes, from Cmd.getErrorInfo() and res/values/strings.xml.
# These appear as a single unencrypted byte at ack_hex[16:18] when the lock
# rejects a command.
_BLE_ERRORS = {
    "F0": "too many 4-digit access codes (max 10; use 5-8 digits)",
    "F1": "battery too low for an OTA update",
    "F5": "Bluetooth connection problem — try again later",
    "F8": "cannot change the password",
    "F9": "this credential's valid time period has not started yet",
    "FA": "lock reported a system error",
    "FB": "a maximum has been reached",
    "FD": "this door code has been used before",
    "FF": "wrong password — the lock rejected the credential in the command",
}


# Access-log event types.  The app resolves these through a two-stage string
# switch in UnlockRecordAdapter — the code maps to an index, and the index maps
# to a label hundreds of lines away — so the code and its meaning are never
# adjacent in the source.
#
# An earlier reading concluded the label switch stopped at index 31, and left
# every code from 42 up unnamed.  It does not: the higher indices are written as
# character literals (case '%': is index 37), which that reading missed.  Each
# label below was resolved from code to index to string resource, and the codes
# whose label the app computes some other way are left out, so they still show
# as "type N" rather than a guess.
#
# Labels already published keep their wording, so an automation matching on
# event_type keeps working, with one exception: 4 was "physical key" and is
# really "Unlocked Manually" (turning the thumb-turn).  The key is 83.
#
# These say *how* the lock was opened or what it reported, not which credential
# was used: fingerprint and RFID slots are told apart through separate sensor
# lists that these locks do not expose.
# Credential slots that mean "no credential": all ones, in the one-, two- and
# four-byte widths the lock and the cloud log use.  They mark events that are not
# somebody unlocking, such as an auto-lock or a door event.
NO_CREDENTIAL_SLOTS = frozenset({0xFF, 0xFFFF, 0xFFFFFFFF})

_OPEN_TYPE_LABELS = {
    "2": "keypad",
    "4": "unlocked manually",
    "6": "lock clock updated",
    "7": "alarm",
    "8": "low battery",
    "9": "emergency code",
    "12": "one-time code",
    "14": "keypad",
    "16": "guest code",
    "17": "guest one-time code",
    "21": "one-time code",
    "31": "long-term guest one-time code",
    "38": "auto-lock skipped, door open",
    "39": "key cover on",
    "40": "key cover off",
    "41": "locked at the touchscreen",
    "42": "auto lock",
    "43": "locked by app",
    "44": "locked by keypad",
    "45": "rain mode on",
    "46": "rain mode off",
    "47": "locked by the logo button",
    "48": "locked by lifting the handle",
    "49": "locked by pushing the handle down",
    "50": "unlocked by pushing the handle down",
    "51": "welcome mode on",
    "52": "welcome mode off",
    "54": "app (unit owner)",
    "55": "access code (unit owner)",
    "56": "fingerprint",
    "57": "RFID card",
    "58": "locked by Z-Wave",
    "59": "lock calibration",
    "60": "exit button",
    "61": "wireless doorbell",
    "62": "door not closed",
    "66": "multi-tier verification",
    "71": "forced unlock",
    "72": "power restored, clock set",
    "73": "duress unlock",
    "75": "twin credential",
    "76": "safe power cable disconnected",
    "77": "duress alert",
    "78": "safe mode on",
    "79": "safe mode off",
    "80": "locked manually",
    "82": "door sensor opening",
    "83": "physical key",
    "84": "doorbell pressed",
    "85": "bolt malfunction",
    "86": "router connection failed",
    "88": "server connection failed",
    "89": "server connected",
    "91": "empty data frame",
    "92": "face (Visage ID)",
    "93": "Apple Home Key",
    "94": "locked via Apple Home Key",
    "96": "server disconnected",
    "97": "lock malfunction",
    "98": "welcome mode exit error",
    "99": "access code with Home Key",
    "100": "locked via access code",
    "101": "locked via access code with Home Key",
    "102": "Visage ID failed repeatedly",
    "103": "Visage ID triggered frequently",
    "104": "4 Visage ID failures today",
    "105": "virtual keypad",
    "106": "HomeKit NFC",
    "107": "locked via HomeKit NFC",
    "108": "fingerprint false trigger",
    "110": "lock and door sensor disagree",
    "111": "portal",
    "112": "locked via portal",
    "113": "Google",
    "114": "locked via Google",
    "115": "Alexa",
    "116": "locked via Alexa",
    "117": "door sensor closing",
}


def describe_open_type(code: str | None) -> str:
    """Readable name for an access-log event type, or the raw code if unknown."""
    if code is None:
        return "unknown"
    return _OPEN_TYPE_LABELS.get(str(code), f"type {code}")


# Codes worth trying the same call again for. These are timeouts somewhere in
# the chain — the cloud relaying, or the hub reaching the lock over BLE — rather
# than a refusal, so the identical request can succeed seconds later. Everything
# else (930 not associated, 943 hub offline, 901 lock not found) is a state that
# an immediate retry cannot change.
_TRANSIENT_CODS = frozenset({"408", "942"})


def is_transient_cod(code: str | None) -> bool:
    """Whether a cloud error code is worth one immediate retry."""
    return str(code) in _TRANSIENT_CODS


def mask_email(address: str | None) -> str:
    """Mask an account address for logging.

    This integration asks reporters to paste debug logs into public issues, so
    anything logged should be assumed public. One address has already ended up
    on a GitHub issue that way. Keeping the domain and a single character is
    enough to tell two accounts apart in a log without publishing either.
    """
    if not address:
        return "(unset)"
    local, sep, domain = str(address).partition("@")
    if not sep:
        return f"{local[:1]}***"
    return f"{local[:1]}***@{domain}"


def describe_ble_error(code: str) -> str:
    """Human-readable meaning for a lock-side BLE error byte."""
    return _BLE_ERRORS.get(str(code).upper(), "unknown lock error")


async def api_get_heartbeat(
    session: aiohttp.ClientSession,
    jwt: str,
    des3_key: bytes,
    device_id: str,
    model: str = "Pixel 8 Pro",
) -> dict[str, Any] | None:
    """Fetch the account's MQTT push configuration.

    ``POST getHeartbeatTime`` returns ``{heartbeat, mqttConfigs}`` where
    mqttConfigs is ``{clientId, host, port}`` (HeartbeatTimeApiResponse /
    MqttConfigApiResponse).  The request carries the *client's* deviceId and
    model, not a lock, which is why this looks like the app's own push channel
    rather than per-lock configuration.

    ``clientId`` is the only MQTT client id the API exposes, and
    MqttConnectionOption can build its username as ``{user_client_id}_{email}``
    — so this is the missing half of the broker's subscription authorisation.

    Returns the parsed config, or None on failure.
    """
    req = {"deviceId": device_id, "model": model}
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "getHeartbeatTime",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
        ) as resp:
            body = await resp.json(content_type=None)
            cod = str(body.get("cod"))
            if cod != "200":
                _LOGGER.warning(
                    "getHeartbeatTime failed: cod=%s (%s)", cod, describe_cod(cod)
                )
                return None
            cfg = body.get("mqttConfigs") or {}
            result = {
                "heartbeat": body.get("heartbeat"),
                "client_id": cfg.get("clientId"),
                "host": cfg.get("host"),
                "port": cfg.get("port"),
            }
            _LOGGER.debug("getHeartbeatTime: %s", result)
            return result
    except Exception:
        _LOGGER.exception("getHeartbeatTime request failed")
        return None


async def api_query_passwords(
    session: aiohttp.ClientSession,
    jwt: str,
    email: str,
    des3_key: bytes,
    lock: dict,
    nonce: str | None = None,
    caps: LockCapabilities | None = None,
    max_pages: int = 16,
) -> list[dict] | None:
    """Read the lock's credential list via QueryPwd147 (0x93).

    The cloud's ``hc`` field is only a copy of the host password, and the app
    updates its own copy locally whenever the host code is changed on the lock
    (BindLockManager after SetHostPwdCmd).  So ``hc`` can fall behind the lock.
    This asks the lock directly, the way the app does.

    Returns the credential entries, or None if the query failed.  The host
    password is the entry whose ``pwd_id`` is 0.
    """
    mc = str(lock["mc"])
    uuid = lock["ID"]
    five_hundred = bool((caps or DEFAULT_CAPABILITIES).supports_500_group_password)

    entries: list[dict] = []
    position = 0
    for _ in range(max_pages):
        cmd_hex = build_query_pwd_cmd(mc, uuid, position=position, nonce=nonce)
        req = {
            "acct": email,
            "hubid": lock.get("hubid", ""),
            "dv": uuid,
            "cmd": cmd_hex,
            "mdna": lock.get("iotdm", ""),
        }
        para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
        try:
            async with session.post(
                API_BASE + "senddata",
                json={**COMMON_BODY, "para": para},
                headers=_headers(jwt),
                timeout=aiohttp.ClientTimeout(total=SENDDATA_TIMEOUT),
            ) as resp:
                body = await resp.json(content_type=None)
                cod = str(body.get("cod"))
                if cod != "200" or "ACK" not in body:
                    _LOGGER.warning(
                        "query passwords failed: cod=%s lock=%s page=%d (%s)",
                        cod, lock.get("blename"), position, describe_cod(cod),
                    )
                    return None
                page = parse_pwd_list_ack(body["ACK"], mc, uuid, five_hundred)
                if page is None:
                    return None
        except Exception:
            _LOGGER.exception(
                "query passwords request failed for lock %s", lock.get("blename")
            )
            return None

        entries = dedupe_credentials(entries + (page.get("entries") or []))

        # The lock states how many credentials it holds; stop once we have them
        # all rather than trusting the page counters.
        total = page.get("total") or 0
        if page.get("is_end", True) or (total and len(entries) >= total):
            break
        position = int(page.get("cur_page", position)) + 1

    return entries


def build_query_log_cmd(
    master_code: str,
    uuid: str,
    nonce: str | None = None,
    caps: LockCapabilities | None = None,
) -> str:
    """Build a SyncUnlockRecord frame — reads the access log from the lock.

    The cloud's getlkhist only serves what was uploaded historically, which on
    the hardware tested here is either nothing or records years old.  The app
    reads current activity from the lock instead, which is what this does.

    Layout is the same shape as the other queries:

        cmd + mc_len + enc_mc + nonce

    The command code depends on the hardware — 0x53 for attendance locks, 0x78
    for the wider "log 120" format, 0x04 otherwise.
    """
    caps = caps or DEFAULT_CAPABILITIES
    enc_mc = encrypt_master_code(master_code, uuid)
    raw = _assemble_fields(
        caps.log_cmd_code,
        f"{len(enc_mc) // 2:d}",
        enc_mc,
        (nonce or "").upper(),
    )
    return _aes_wrap(raw, derive_aes_key(master_code, uuid))


def _seasonal_offsets(zone: tzinfo) -> set[timedelta | None]:
    """A zone's UTC offsets this year: one, or two where clocks change."""
    year = datetime.now(zone).year
    return {datetime(year, month, 1, tzinfo=zone).utcoffset() for month in (1, 7)}


def lock_timezone(lock: dict) -> tzinfo | None:
    """The zone the lock's clock runs in, from the lock list's ``tz`` ("+11:00").

    The app reads log times, and builds the paged log query's date range, in
    this zone: TimeZoneUtil does TimeZone.getTimeZone("GMT" + tz). None when the
    field is missing or unreadable, which means local time, just as the app
    falls back to the phone's own zone.

    The offset can be out of date. Two locks in US Eastern still reported -4:00
    in December, while their clocks had moved to -5:00 (#10). The app gets away
    with it because it shows the time in the same offset it reads it in, but an
    absolute timestamp comes out an hour early. So an offset that Home
    Assistant's own zone uses in either season means that zone, daylight saving
    included. Any other offset is a lock somewhere else, and is used as it is.
    """
    match = re.fullmatch(r"([+-])(\d{1,2})(?::?(\d{2}))?", str(lock.get("tz") or "").strip())
    if not match:
        return None
    sign, hours, minutes = match.group(1), int(match.group(2)), int(match.group(3) or 0)
    if hours > 14 or minutes > 59:
        return None
    offset = timedelta(hours=hours, minutes=minutes)
    if sign == "-":
        offset = -offset
    home = dt_util.DEFAULT_TIME_ZONE
    if offset in _seasonal_offsets(home):
        return home
    return timezone(offset)


def paging_window(tz: tzinfo | None, now: datetime | None = None) -> tuple[int, int]:
    """The date range the app asks a lock's log for: the last seven days.

    Midnight six days ago to the last millisecond of today, both in the lock's
    own zone (UnlockRecordFragment). The app never sends a real start with an
    open end. Sending one is what this integration did, and the lock answered
    with a single page that stopped well short of the newest records (#16).
    """
    now = (now or datetime.now(timezone.utc)).astimezone(tz)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = midnight - timedelta(days=6)
    end = midnight + timedelta(days=1) - timedelta(milliseconds=1)
    return int(start.timestamp() * 1000), int(end.timestamp() * 1000)


def _decode_packed_datetime(hex12: str, tz: tzinfo | None = None) -> int | None:
    """Decode a 6-byte packed yyMMddHHmmss timestamp to epoch milliseconds.

    Each byte holds one component as hex digits that read as decimal — 0x25 is
    the year 25, not 37.  This is the inverse of the encoding used when building
    a status query, and DataUtils.m86669x in the app.

    The lock keeps wall-clock time in its own zone, so it is read in ``tz`` (see
    lock_timezone), or in local time when that is unknown.
    """
    if len(hex12) < 12:
        return None
    try:
        parts = [int(hex12[i:i + 2], 16) for i in range(0, 12, 2)]
    except ValueError:
        return None
    year, month, day, hour, minute, second = parts
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 60):
        return None
    try:
        stamp = datetime(2000 + year, month, day, hour, minute, second, tzinfo=tz)
    except ValueError:
        return None
    return int(stamp.timestamp() * 1000)


def parse_log_ack(
    ack_hex: str,
    master_code: str,
    uuid: str,
    caps: LockCapabilities | None = None,
    tz: tzinfo | None = None,
) -> list[dict] | None:
    """Parse a SyncUnlockRecord response into access-log records.

    After the AES payload is decrypted, the first byte is a header and the rest
    is a flat array of fixed-width records (SyncUnlockRecordCmd.getAllLockRecord):

        date(6B) | open_type(1B) | slot(2B) | record_id(2B)

    on the wide formats, or a 1-byte slot on the legacy one.  A trailing partial
    record is ignored, as the app does.
    """
    caps = caps or DEFAULT_CAPABILITIES
    width = caps.log_record_chars
    h = ack_hex.upper()
    try:
        payload = bytes.fromhex(h[16:-2])
        if len(payload) == 0 or len(payload) % 16 != 0:
            code = h[16:18]
            _LOGGER.debug(
                "query log rejected: %s — %s", code, describe_ble_error(code)
            )
            return None
        d = AES.new(derive_aes_key(master_code, uuid), AES.MODE_ECB).decrypt(payload).hex().upper()

        body = d[2:]                      # first byte is a header
        usable = len(body) - (len(body) % width)
        records: list[dict] = []
        for start in range(0, usable, width):
            rec = body[start:start + width]
            timestamp = _decode_packed_datetime(rec[0:12], tz)
            if timestamp is None:
                # Zero padding at the end of the block decodes as an impossible
                # date; that marks the end of the real records.
                break
            if width == LOG_RECORD_CHARS_WIDE:
                slot = int(rec[14:16], 16) + int(rec[16:18], 16) * 256
                record_id = int(rec[18:20], 16) + int(rec[20:22], 16) * 256
                no_credential = slot == 0xFFFF
            else:
                slot = int(rec[14:16], 16)
                record_id = int(rec[16:18], 16) + int(rec[18:20], 16) * 256
                no_credential = slot == 0xFF
            if no_credential:
                # An all-ones slot is the "no credential" sentinel, used for
                # events that are not somebody unlocking — auto-lock, door
                # events and similar.  The cloud log uses the same convention
                # (pid 255 in its one-byte form).
                slot = None
            records.append({
                "tm": timestamp,
                "co": str(int(rec[12:14], 16)),  # open type, as getlkhist reports it
                "pid": slot,
                "id": record_id,
                "na": "",
            })
        return records
    except Exception:
        _LOGGER.exception("Failed to parse access log ACK: %s", ack_hex[:60])
        return None


async def api_query_lock_log(
    session: aiohttp.ClientSession,
    jwt: str,
    email: str,
    des3_key: bytes,
    lock: dict,
    nonce: str | None = None,
    caps: LockCapabilities | None = None,
) -> list[dict] | None:
    """Read the access log directly from the lock via senddata."""
    mc = str(lock["mc"])
    uuid = lock["ID"]
    cmd_hex = build_query_log_cmd(mc, uuid, nonce, caps)
    req = {
        "acct": email,
        "hubid": lock.get("hubid", ""),
        "dv": uuid,
        "cmd": cmd_hex,
        "mdna": lock.get("iotdm", ""),
    }
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "senddata",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
            timeout=aiohttp.ClientTimeout(total=SENDDATA_TIMEOUT),
        ) as resp:
            body = await resp.json(content_type=None)
            cod = str(body.get("cod"))
            if cod != "200" or "ACK" not in body:
                _LOGGER.warning(
                    "query lock log failed: cod=%s lock=%s (%s)",
                    cod, lock.get("blename"), describe_cod(cod),
                )
                return None
            return parse_log_ack(body["ACK"], mc, uuid, caps, lock_timezone(lock))
    except Exception:
        _LOGGER.exception("query lock log failed for lock %s", lock.get("blename"))
        return None


def _digits_to_packed_hex(digits: str) -> str:
    """Encode a decimal digit string as one byte per pair (DataUtils.m86646a).

    Each two decimal digits become the byte whose hex representation reads as
    those digits — "26" becomes 0x1A.  This is the same encoding used for the
    timestamp in a status query.
    """
    return "".join(f"{int(digits[i:i + 2]):02x}" for i in range(0, len(digits), 2))


def _paging_bounds(epoch_ms: int | None, tz: tzinfo | None = None) -> tuple[str, str]:
    """Encode one end of the paged-log date range.

    Returns (date, time) — 3 bytes of yyMMdd and 5 bytes of yyMMddHHmm, in the
    lock's own zone as the app writes them (getNum6StringByLong with the lock's
    time zone), or local time when that is unknown.  A non-positive bound
    becomes the "unlimited" sentinels.  The app only sends those when both ends
    are open, asking for the whole log.
    """
    if not epoch_ms or epoch_ms <= 0:
        return PAGING_DATE_UNLIMITED, PAGING_TIME_UNLIMITED
    stamp = datetime.fromtimestamp(epoch_ms / 1000, tz)
    return (
        _digits_to_packed_hex(stamp.strftime("%y%m%d")),
        _digits_to_packed_hex(stamp.strftime("%y%m%d%H%M")),
    )


def build_paging_log_cmd(
    master_code: str,
    uuid: str,
    position: int = 1,
    start_ms: int | None = None,
    end_ms: int | None = None,
    nonce: str | None = None,
    caps: LockCapabilities | None = None,
    tz: tzinfo | None = None,
) -> str:
    """Build a PagingLogCmd frame — the paged, date-bounded access-log query.

    Where SyncUnlockRecord returns the whole log in one large response, this
    asks for a bounded window one page at a time, which is what makes it usable
    on locks whose BLE link cannot carry the bulk transfer.

    ``position`` is the 1-based number of the first record wanted, not a page
    number: the app starts at 1 and continues from the count the lock last
    reported, plus one (PagingLogCmdDataSource). This sent page numbers from 0.

    Layout (PagingLogCmd.getData):

        cmd | mc_len | enc_mc | start_date | end_date | position | start_time |
        end_time | nonce
    """
    caps = caps or DEFAULT_CAPABILITIES
    enc_mc = encrypt_master_code(master_code, uuid)
    start_date, start_time = _paging_bounds(start_ms, tz)
    end_date, end_time = _paging_bounds(end_ms, tz)
    raw = _assemble_fields(
        caps.paging_log_cmd_code,
        f"{len(enc_mc) // 2:d}",
        enc_mc,
        start_date,
        end_date,
        f"{position & 0xFF:02x}{(position >> 8) & 0xFF:02x}",  # 2-byte little endian
        start_time,
        end_time,
        (nonce or "").upper(),
    )
    return _aes_wrap(raw, derive_aes_key(master_code, uuid))


def parse_paging_log_ack(
    ack_hex: str,
    master_code: str,
    uuid: str,
    cmd_code: str | None = None,
    tz: tzinfo | None = None,
) -> dict[str, Any] | None:
    """Parse a PagingLogCmd response.

    Header is total, current and the record count in this page, each a 2-byte
    little-endian value. ``total`` is the number of records in the requested
    range and ``current`` the position of the last one delivered so far, which
    is why the next request starts at ``current + 1``. Then fixed-width records,
    whose middle differs by command (Log124Cmd / Log148Cmd):

        0x7C: date(6B) | open_type(1B) | slot(4B LE)                    | record_id(2B LE)
        0x94: date(6B) | open_type(1B) | slot(2B LE) | related_user(2B LE) | record_id(2B LE)

    Reading the 0x94 form as one 4-byte slot merged the related user into the
    slot number.
    """
    h = ack_hex.upper()
    try:
        payload = bytes.fromhex(h[16:-2])
        if len(payload) == 0 or len(payload) % 16 != 0:
            code = h[16:18]
            _LOGGER.debug(
                "paged log rejected: %s — %s", code, describe_ble_error(code)
            )
            return None
        d = AES.new(derive_aes_key(master_code, uuid), AES.MODE_ECB).decrypt(payload).hex().upper()
        if len(d) < 12:
            _LOGGER.debug("paged log reply too short to hold a header: %s", d)
            return None

        def le16(chunk: str) -> int:
            return int(chunk[0:2], 16) + int(chunk[2:4], 16) * 256

        total = le16(d[0:4])
        current = le16(d[4:8])
        count = le16(d[8:12])

        body = d[12:]
        records: list[dict] = []
        for i in range(count):
            start = i * PAGING_LOG_RECORD_CHARS
            rec = body[start:start + PAGING_LOG_RECORD_CHARS]
            if len(rec) < PAGING_LOG_RECORD_CHARS:
                break
            timestamp = _decode_packed_datetime(rec[0:12], tz)
            if timestamp is None:
                break
            record = {"tm": timestamp, "co": str(int(rec[12:14], 16)), "na": ""}
            if str(cmd_code or "").upper() == CMD_PAGING_LOG_148:
                slot = le16(rec[14:18])
                record["related_user"] = le16(rec[18:22])
            else:
                slot = sum(int(rec[14 + n * 2:16 + n * 2], 16) << (8 * n) for n in range(4))
            record["pid"] = None if slot in NO_CREDENTIAL_SLOTS else slot
            record["id"] = le16(rec[22:26])
            records.append(record)
        return {
            "records": records,
            "total": total,
            "current": current,
            "is_end": current >= total,
        }
    except Exception:
        _LOGGER.exception("Failed to parse paged log ACK: %s", ack_hex[:60])
        return None


async def api_query_lock_log_paged(
    session: aiohttp.ClientSession,
    jwt: str,
    email: str,
    des3_key: bytes,
    lock: dict,
    start_ms: int | None = None,
    end_ms: int | None = None,
    nonce: str | None = None,
    caps: LockCapabilities | None = None,
    max_pages: int = 8,
    exchange: Callable[[str], Awaitable[str | None]] | None = None,
) -> list[dict] | None:
    """Read the access log a page at a time, bounded by a date range.

    Preferred over the bulk read on locks whose BLE link cannot carry a large
    response — the bulk form returns the whole log at once and times out, where
    a bounded page is small enough to get through.

    ``exchange`` carries each page's frame instead of senddata and returns the
    lock's ACK, or None. A hubless lock is reached over the MQTT broker only:
    senddata relays through a Secure LINK hub and refuses those with cod=930,
    which is all the log read ever got from them (#16).

    Paged the way the app pages it (PagingLogCmdDataSource): the first request
    asks for record 1, each next one for the lock's reported position plus one,
    until that position reaches the total. A page that does not come back
    usable is asked for once more. The app tries five times, but over the broker
    each try can wait twenty seconds. Records seen twice are kept once.
    """
    mc = str(lock["mc"])
    uuid = lock["ID"]
    name = lock.get("blename") or uuid
    caps = caps or DEFAULT_CAPABILITIES
    tz = lock_timezone(lock)
    records: list[dict] = []
    seen: set[tuple] = set()
    position = 1

    async def fetch(cmd_hex: str) -> tuple[str | None, str]:
        """One request: the lock's ACK, or None with the reason it is missing."""
        if exchange is not None:
            ack = await exchange(cmd_hex)
            # A missing reply or a refusal from the broker is already logged
            # by the MQTT layer, with its code.
            return ack, "no reply over MQTT (see the MQTT lines above)"
        req = {
            "acct": email,
            "hubid": lock.get("hubid", ""),
            "dv": uuid,
            "cmd": cmd_hex,
            "mdna": lock.get("iotdm", ""),
        }
        para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
        try:
            async with session.post(
                API_BASE + "senddata",
                json={**COMMON_BODY, "para": para},
                headers=_headers(jwt),
                timeout=aiohttp.ClientTimeout(total=SENDDATA_TIMEOUT),
            ) as resp:
                body = await resp.json(content_type=None)
                cod = str(body.get("cod"))
                if cod != "200" or "ACK" not in body:
                    return None, f"senddata cod={cod} ({describe_cod(cod)})"
                return body["ACK"], ""
        except Exception:  # noqa: BLE001 - reported below, the read just ends
            _LOGGER.debug("paged log request failed for %s", name, exc_info=True)
            return None, "senddata request failed"

    for _ in range(max_pages):
        cmd_hex = build_paging_log_cmd(
            mc, uuid, position, start_ms, end_ms, nonce, caps, tz
        )
        page = None
        for attempt in range(2):
            ack, why = await fetch(cmd_hex)
            if ack:
                page = parse_paging_log_ack(ack, mc, uuid, caps.paging_log_cmd_code, tz)
                if page is None:
                    why = (
                        f"a reply that could not be read ({len(ack) // 2} bytes; "
                        "see 'paged log rejected' above)"
                    )
            if page is not None:
                break
            _LOGGER.debug(
                "Lockly paged log: %s, from record %d, attempt %d: %s",
                name, position, attempt + 1, why,
            )
        if page is None:
            return records or None

        for record in page["records"]:
            key = (record["tm"], record["co"], record["id"])
            if key not in seen:
                seen.add(key)
                records.append(record)
        _LOGGER.debug(
            "Lockly paged log: %s from record %d — %d record(s), %d/%d",
            name, position, len(page["records"]), page["current"], page["total"],
        )
        if page["is_end"] or not page["records"] or page["current"] < position:
            break
        position = page["current"] + 1

    return records


def dedupe_credentials(entries: list[dict]) -> list[dict]:
    """Keep the first entry per credential slot, preserving order.

    A lock that returns its whole credential list in one response can still
    report page counters that read as "there is more".  Following them
    re-requests the same page, so the same credentials arrive twice.  The slot
    is unique per credential, so it is the right key to collapse on.
    """
    seen: set = set()
    unique: list[dict] = []
    for entry in entries:
        slot = entry.get("pwd_id")
        if slot in seen:
            continue
        seen.add(slot)
        unique.append(entry)
    return unique


def host_password_from(entries: list[dict]) -> str | None:
    """Pick the host credential out of a queried list.

    QueryPwdUtil.m87342t returns the entry whose pwd_id is 0.
    """
    for entry in entries or []:
        if entry.get("pwd_id") == 0:
            return entry.get("password") or None
    return None


def _ack_reports_success(ack_hex: str, master_code: str, uuid: str) -> tuple[bool, str]:
    """Decide whether a lock/unlock ACK means the lock actually acted.

    ``cod=200`` only means the cloud accepted the request and the hub relayed it.
    The lock's own verdict is in the ACK frame, so a NACK must not be reported to
    Home Assistant as a successful unlock.

    A rejection comes back as a short, unencrypted frame whose cmd-type byte is
    ``0C`` rather than ``0A``, followed by one error byte (``Cmd.getErrorCode``
    reads exactly this offset). A success carries an AES-encrypted status block.

    Returns (accepted, detail).
    """
    if not ack_hex:
        return False, "no ACK returned"
    h = ack_hex.upper()
    try:
        payload = bytes.fromhex(h[16:-2])
        if len(payload) == 0:
            return False, "lock returned an empty ACK"
        if len(payload) % 16 != 0:
            # Short frame = rejection; the first payload byte is the error code.
            code = h[16:18]
            return False, f"lock rejected the command: {code} — {describe_ble_error(code)}"
        d = AES.new(derive_aes_key(master_code, uuid), AES.MODE_ECB).decrypt(payload).hex()
        status = int(d[8:10], 16) if len(d) >= 10 else None
        return True, f"lock ACK status=0x{status:02X}" if status is not None else "lock ACK"
    except Exception:
        return False, f"unparseable ACK {ack_hex[:24]}"


async def _api_send_directive(
    session: aiohttp.ClientSession,
    jwt: str,
    email: str,
    des3_key: bytes,
    lock: dict,
    directive: str,
    cmd_hex: str,
    result: dict | None = None,
) -> bool:
    """Send a lock/unlock directive via senddata.

    Returns True only when the cloud accepted the request *and* the lock's ACK
    frame parses as an acknowledgement.
    """
    hub_id = str(lock.get("hubid") or "")
    if not hub_id:
        # Not an error, and not a dead end: senddata relays through a hub, so a
        # WiFi-native lock can never use it, and the caller falls back to the
        # MQTT transport that does control these locks. Confirmed on two
        # PGK728WRHK from 0.7.4. This used to be logged at ERROR, once per
        # command, on hardware that was working.
        _LOGGER.debug(
            "Lockly: %s has no hub, so senddata cannot serve it — using the "
            "MQTT transport instead",
            lock.get("blename") or lock.get("ID"),
        )
        return False

    req = {
        "acct": email,
        "hubid": hub_id,
        "dv": lock["ID"],
        "cmd": cmd_hex,
        "mdna": lock.get("iotdm", ""),
        "directive": directive,
    }
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "senddata",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
            timeout=aiohttp.ClientTimeout(total=SENDDATA_TIMEOUT),
        ) as resp:
            body = await resp.json(content_type=None)
            cod = str(body.get("cod"))
            ack = body.get("ACK", "")
            # Reported back so the caller can tell a timeout worth retrying from
            # a refusal that will not change. Without it every failure looks
            # alike and a transient one falls straight through to the fallback.
            if result is not None:
                result["cod"] = cod
            _LOGGER.debug(
                "senddata directive=%s cod=%s ack=%s lock=%s",
                directive, cod, ack or "(none)", lock.get("blename"),
            )
            if cod != "200":
                _LOGGER.warning(
                    "senddata %s failed: cod=%s lock=%s (%s)",
                    directive, cod, lock.get("blename") or lock["ID"], describe_cod(cod),
                )
                return False
            accepted, detail = _ack_reports_success(ack, str(lock["mc"]), lock["ID"])
            if not accepted:
                _LOGGER.warning(
                    "senddata %s: cloud accepted (cod=200) but lock %s did not — %s",
                    directive, lock.get("blename") or lock["ID"], detail,
                )
            return accepted
    except Exception:
        _LOGGER.exception(
            "senddata directive=%s failed for lock %s", directive, lock.get("blename")
        )
        return False


async def api_unlock(
    session: aiohttp.ClientSession,
    jwt: str,
    email: str,
    des3_key: bytes,
    lock: dict,
    nonce: str | None = None,
    caps: LockCapabilities | None = None,
    lock_pwd_override: str | None = None,
    result: dict | None = None,
) -> bool:
    """Send the command. Returns True if the lock acknowledged."""
    mc = str(lock["mc"])
    lock_pwd = lock_pwd_override if lock_pwd_override is not None else str(lock.get("hc") or "")
    return await _api_send_directive(
        session, jwt, email, des3_key, lock, "unlock",
        build_unlock_cmd(mc, lock["ID"], lock_pwd, nonce, caps=caps),
        result=result,
    )


async def api_lock(
    session: aiohttp.ClientSession,
    jwt: str,
    email: str,
    des3_key: bytes,
    lock: dict,
    nonce: str | None = None,
    caps: LockCapabilities | None = None,
    lock_pwd_override: str | None = None,
    result: dict | None = None,
) -> bool:
    """Send the command. Returns True if the lock acknowledged."""
    mc = str(lock["mc"])
    lock_pwd = lock_pwd_override if lock_pwd_override is not None else str(lock.get("hc") or "")
    return await _api_send_directive(
        session, jwt, email, des3_key, lock, "lock",
        build_lock_cmd(mc, lock["ID"], lock_pwd, nonce, caps=caps),
        result=result,
    )


# ── Access log ────────────────────────────────────────────────────────────────

async def api_get_lock_history(
    session: aiohttp.ClientSession,
    jwt: str,
    des3_key: bytes,
    email: str,
    lock_id: str,
    since_ms: int,
) -> tuple[list[dict], int] | None:
    """Fetch access log events since since_ms (epoch ms).

    Returns (events, last_sync_time_ms) or None on failure.
    events is the raw 'el' list from HistoryQueryBean.
    last_sync_time_ms should be saved and passed back as since_ms next call.
    Response field names (el, LAST_EVENT_SYNC_TIME) come from HistoryQueryBean
    in the APK — validate against live hardware on first deploy.
    """
    req = {"acct": email, "ID": lock_id, "time": str(since_ms)}
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "getlkhist",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
        ) as resp:
            body = await resp.json(content_type=None)
            if str(body.get("cod")) != "200":
                _LOGGER.debug("getlkhist failed: cod=%s lock=%s", body.get("cod"), lock_id)
                return None
            events = body.get("el") or []
            last_sync = body.get("LAST_EVENT_SYNC_TIME") or since_ms
            return list(events), int(last_sync)
    except Exception:
        _LOGGER.exception("getlkhist request failed for lock %s", lock_id)
        return None


# ── Guest / access user management ───────────────────────────────────────────

async def api_list_guests(
    session: aiohttp.ClientSession,
    jwt: str,
    des3_key: bytes,
    lock_id: str,
    admin_acu_id: int,
) -> list[dict] | None:
    """Return guest credential list for a lock, or None on failure.

    Endpoint: POST acu/crdntl/list
    Each item contains: userAcuId, name, pw (PIN), tp (type), startTime,
    endTime, acuStatus ("Y"/"S"), guestType.
    """
    req = {"dv": lock_id, "adminAcuId": admin_acu_id}
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "acu/crdntl/list",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
        ) as resp:
            body = await resp.json(content_type=None)
            _LOGGER.debug("acu/crdntl/list raw response: %s", body)
            if str(body.get("cod")) != "200":
                _LOGGER.error("acu/crdntl/list failed: cod=%s lock=%s", body.get("cod"), lock_id)
                return None
            return body.get("acuMediumList") or []
    except Exception:
        _LOGGER.exception("acu/crdntl/list failed for lock %s", lock_id)
        return None


async def api_add_guest(
    session: aiohttp.ClientSession,
    jwt: str,
    des3_key: bytes,
    lock_id: str,
    name: str,
    passcode: str,
    start_ms: int,
    end_ms: int,
) -> dict | None:
    """Create a time-limited guest user with a PIN code.

    Returns response body dict (contains userAcuId) on success, None on failure.
    Endpoint: POST acu/save

    WARNING: whether the passcode auto-activates on the lock hardware after this
    call is untested. If the guest code does not work physically, call
    api_activate_passcode() (see stub below) after this returns successfully.
    """
    guest_body = {
        "startTime": start_ms,
        "endTime": end_ms,
        "weekData": 0,
        "pw": passcode,
        "pid": 1,
        "pwStatus": "Y",
        "subadm": "false",
        "oacpriv": "false",
    }
    req = {
        "dv": lock_id,
        "name": name,
        "type": "GUEST",
        "userAcuId": 0,
        "acuStatus": "Y",
        "timeType": "MORE_LIMIT",
        "isRetry": False,
        "multipleVerific": 0,
        "acuGuest": guest_body,
    }
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "acu/save",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
        ) as resp:
            body = await resp.json(content_type=None)
            _LOGGER.debug("acu/save raw response: %s", body)
            if str(body.get("cod")) != "200":
                _LOGGER.error("acu/save failed: cod=%s lock=%s", body.get("cod"), lock_id)
                return None
            _LOGGER.info(
                "Guest '%s' created for lock %s — verify PIN activates on lock hardware",
                name, lock_id,
            )
            return body
    except Exception:
        _LOGGER.exception("acu/save failed for lock %s", lock_id)
        return None


async def api_delete_guest(
    session: aiohttp.ClientSession,
    jwt: str,
    des3_key: bytes,
    lock_id: str,
    user_acu_id: int,
    admin_acu_id: int,
) -> bool:
    """Delete a guest user by userAcuId. Returns True on success."""
    req = {
        "dv": lock_id,
        "userAcuId": user_acu_id,
        "adminAcuId": admin_acu_id,
    }
    para = des3_encrypt(des3_key, json.dumps(req, separators=(",", ":")))
    try:
        async with session.post(
            API_BASE + "acu/delete",
            json={**COMMON_BODY, "para": para},
            headers=_headers(jwt),
        ) as resp:
            body = await resp.json(content_type=None)
            if str(body.get("cod")) != "200":
                _LOGGER.error("acu/delete failed: cod=%s lock=%s", body.get("cod"), lock_id)
                return False
            return True
    except Exception:
        _LOGGER.exception("acu/delete failed for lock %s", lock_id)
        return False


# async def api_activate_passcode(
#     session, jwt, des3_key, lock_id: str, user_acu_id: int, pwd_id: int, admin_acu_id: int
# ) -> bool:
#     """POST acu/crdntl/pwList/active — pushes a pending PIN to the lock hardware.
#     para: {"dv": lock_id, "isAdmin": False,
#            "pwList": [{"userId": user_acu_id, "pid": pwd_id, "adminAcuId": admin_acu_id}]}
#     Call after api_add_guest() if the passcode does not auto-activate on the lock.
#     """
