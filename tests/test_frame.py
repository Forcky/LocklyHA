"""Offline checks for the Lockly BLE frame builders.

These assert the exact plaintext layout derived from the Lockly app's
``NewUnlockCmd.getData`` / ``HexUtils.m86802c``.  They need no hardware and no
network, so they catch a regression in the frame before it ever reaches a lock.

Run inside the Home Assistant container:

    docker exec homeassistant python /config/test_frame.py
"""
from __future__ import annotations

import asyncio
import sys
from datetime import datetime

from Crypto.Cipher import AES

from custom_components.lockly.api import (
    _digits_to_packed_hex,
    api_query_lock_log_paged,
    lock_timezone,
    paging_window,
    parse_paging_log_ack,
    build_lock_cmd,
    build_set_auto_lock_cmd,
    disable_auto_lock_in_settings,
    enable_auto_lock_in_settings,
    build_paging_log_cmd,
    build_query_pwd_cmd,
    build_query_status_cmd,
    build_unlock_cmd,
    crc8_lockly,
    dedupe_credentials,
    describe_ble_error,
    describe_open_type,
    derive_aes_key,
    encrypt_master_code,
    host_password_from,
    mask_email,
    parse_ack,
    parse_log_ack,
    parse_pwd_list_ack,
)
from custom_components.lockly import _MANGLED_ID, LocklyCoordinator
from custom_components.lockly.capabilities import (
    LockCapabilities,
    resolve_capabilities,
)

# "Front Door" — one of the locks whose status queries are known to succeed.
MC = "59563738"
UUID = "280033003131470432353835"
HC = "980798"
NONCE = "02649931F6485436"

# Field offsets in hex characters within the decrypted plaintext.
_ACTION = slice(36, 38)
_STR3 = slice(38, 40)

_failures: list[str] = []


def check(label: str, actual, expected) -> None:
    if actual == expected:
        print(f"  ok   {label}")
    else:
        print(f"  FAIL {label}\n         expected: {expected}\n         actual:   {actual}")
        _failures.append(label)


def decrypt_frame(frame_hex: str, mc: str, uuid: str) -> str:
    """Recover the AES plaintext hex from a built BLE frame."""
    frame = bytes.fromhex(frame_hex)
    assert frame[:4] == bytes([0xA1, 0xB2, 0xC3, 0xD4]), "bad frame magic"
    total_len = frame[4] + frame[5] * 256
    assert total_len == len(frame), f"length field {total_len} != actual {len(frame)}"
    assert frame[-1] == crc8_lockly(frame[:-1]), "CRC-8 mismatch"
    payload = frame[6:-2]
    return AES.new(derive_aes_key(mc, uuid), AES.MODE_ECB).decrypt(payload).hex().upper()


def test_unlock_plaintext() -> None:
    """The field-by-field layout of a hub-relayed unlock."""
    print("unlock frame plaintext")
    enc_mc = encrypt_master_code(MC, UUID)
    plaintext = decrypt_frame(build_unlock_cmd(MC, UUID, HC, NONCE), MC, UUID)

    # 22 | 08 | enc_mc | 02 | hc expanded | 01 | 01 | 01 | nonce | zero padding
    expected = (
        "22"                    # NewUnlockCmd
        "08"                    # master code length in bytes
        + enc_mc                # master code XOR uuid
        + "02"                  # getUnLockType() = host
        + "090800070908"        # HexUtils.m86803d("980798") — the hc lock password
        + "00"                  # DataUtils.m86645J(pwdId=0) — host slot
        + "01"                  # str2 = unlock
        + "01"                  # str3 = 1, hub-relayed  <-- the field that was wrong
        + NONCE                 # stored nonce from the last status ACK
        + "00" * 4              # zero padding to the AES block
    )
    check("plaintext", plaintext, expected)
    check("length is 2 AES blocks", len(plaintext) // 2, 32)
    check("hc is present", "090800070908" in plaintext, True)
    # Field offsets in hex characters: cmd 0, mc_len 2, enc_mc 4, unlock_type 20,
    # hc 22, slot 34, action 36, str3 38, nonce 40.
    check("str3 is hub (01), not direct (00)", plaintext[_STR3], "01")
    check("slot field is host slot 0", plaintext[34:36], "00")
    check("nonce at expected offset", plaintext[40:56], NONCE)


def test_lock_differs_only_in_action() -> None:
    """Lock and unlock share the frame; only the action field changes."""
    print("lock vs unlock")
    unlock = decrypt_frame(build_unlock_cmd(MC, UUID, HC, NONCE), MC, UUID)
    lock = decrypt_frame(build_lock_cmd(MC, UUID, HC, NONCE), MC, UUID)
    diffs = [i for i, (a, b) in enumerate(zip(unlock, lock)) if a != b]
    check("exactly one differing hex position", len(diffs), 1)
    check("unlock action byte", unlock[_ACTION], "01")
    check("lock action byte", lock[_ACTION], "02")


def test_nonce_omitted_when_absent() -> None:
    """A missing nonce drops the field rather than sending zeros."""
    print("nonce omitted when unknown")
    without = decrypt_frame(build_unlock_cmd(MC, UUID, HC, None), MC, UUID)
    withnonce = decrypt_frame(build_unlock_cmd(MC, UUID, HC, NONCE), MC, UUID)
    check("shorter without nonce", len(without.rstrip("0")) < len(withnonce.rstrip("0")), True)
    check("nonce absent", NONCE in without, False)


def test_82_cmd_host_frame() -> None:
    """The 0x52 frame a WiFi-native lock expects, field by field.

    Every assertion here comes from NewUnlockCmd.getData's isSupport82Cmd branch
    and the helpers it calls, not from a capture: getUserId() -> getCmdLenString
    (two bytes, little-endian), DataUtils.p (epoch ms, eight bytes little-endian)
    in place of the stored nonce, and encryptType 11 in the type byte's low
    nibble.  A PGK728WRHK is type 105.
    """
    print("0x52 host frame")
    caps = LockCapabilities(lock_type=105, model="PGK728WRHK")
    enc_mc = encrypt_master_code(MC, UUID)
    frame = build_unlock_cmd(MC, UUID, HC, NONCE, caps=caps)
    plaintext = decrypt_frame(frame, MC, UUID)

    check("command is 0x52", plaintext[:2], "52")
    check("mc_len + enc_mc unchanged", plaintext[2:20], "08" + enc_mc)
    check("unlock type is host", plaintext[20:22], "02")
    check("hc is present", plaintext[22:34], "090800070908")
    # getUserId() on an isSupportAccessUser lock is BluetoothBean.getUserId(),
    # and isOwner() is defined as userId == 0 && adminId == 0.
    check("user id is two zero bytes", plaintext[34:38], "0000")
    check("action after the two-byte slot", plaintext[38:40], "01")
    check("str3 after the action", plaintext[40:42], "01")

    tail = plaintext[42:58]
    check("tail is 8 bytes", len(tail), 16)
    check("stored nonce is not sent", NONCE in plaintext, False)
    sent_ms = int.from_bytes(bytes.fromhex(tail), "little")
    now_ms = int(datetime.now().timestamp() * 1000)
    check("tail is the current epoch in ms", abs(sent_ms - now_ms) < 60_000, True)

    type_byte = bytes.fromhex(frame)[-2]
    check("encrypt type is 0xB", type_byte & 0x0F, 0x0B)


def test_22_cmd_type_byte_unchanged() -> None:
    """The 0x22 path keeps encryptType 5 — only the 0x52 branch overrides it."""
    print("0x22 type byte")
    frame = bytes.fromhex(build_unlock_cmd(MC, UUID, HC, NONCE))
    check("encrypt type is 5", frame[-2] & 0x0F, 0x5)
    status = bytes.fromhex(build_query_status_cmd(MC, UUID))
    check("status query is 5 too", status[-2] & 0x0F, 0x5)
    pwd = bytes.fromhex(build_query_pwd_cmd(MC, UUID, 0, NONCE))
    check("QueryPwd147 is 5 too", pwd[-2] & 0x0F, 0x5)


def test_status_frame_unchanged() -> None:
    """The status query frame is known-good; the refactor must not alter it."""
    print("status query frame")
    enc_mc = encrypt_master_code(MC, UUID)
    plaintext = decrypt_frame(build_query_status_cmd(MC, UUID), MC, UUID)
    check("starts with 1E + len + enc_mc", plaintext[:4] + plaintext[4:20], "1E08" + enc_mc)
    check("length is 2 AES blocks", len(plaintext) // 2, 32)


def test_ack_parse_real_capture() -> None:
    """Parse a real ACK captured from this account's hardware."""
    print("ACK parsing (live capture)")
    ack = ("A1B2C3D429000A1E95A9B99DCBC5945E531B5EB4A643BA93BE5696D79B9791D9"
           "392AC7509E8BB800A2")
    parsed = parse_ack(ack, MC, UUID)
    check("is_locked", parsed.get("is_locked"), True)
    check("nonce extracted", parsed.get("ble_nonce"), NONCE)
    check("lock_type present", isinstance(parsed.get("lock_type"), int), True)
    volts = (parsed.get("wakeup_voltage") or 0) / 100
    check("battery voltage plausible for 4xAA", 3.5 < volts < 6.6, True)
    print(f"       lock_type={parsed.get('lock_type')} wakeup={volts:.2f}V")


def _status_plaintext(lock_type: int, bytes_10_18: str) -> str:
    """A 32-byte status block: firmware, status byte, the battery bytes, type."""
    d = "03000024" + "00" + bytes_10_18
    d += "00" * ((36 - len(d)) // 2)
    d += f"{lock_type:02x}"
    return d + "00" * ((64 - len(d)) // 2)


def test_lithium_battery_status() -> None:
    """A rechargeable-pack lock reports a percentage where AA locks put volts.

    QueryLockStatusCmd reads byte 7 as the percentage for lithiumBattery()
    models and skips the voltages. Decoding those bytes as voltages put
    653.76 V on a PGK728WRHK (#10), and the AA curve clamped that to 100 %.
    """
    print("lithium battery status")
    # 60 FF are the two bytes that read as 653.76 V on #10.
    visage = parse_ack(_wrap_response(_status_plaintext(105, "60ff" + "60" + "00")), MC, UUID)
    check("lock type read", visage.get("lock_type"), 105)
    check("byte 7 is the percentage", visage.get("battery_percent"), 96)
    check("no voltage is invented", "wakeup_voltage" in visage, False)
    check("nor a start voltage", "start_voltage" in visage, False)

    pending = parse_ack(_wrap_response(_status_plaintext(105, "60ff" + "60" + "f1")), MC, UUID)
    check("F1 means not measured yet", "battery_percent" in pending, False)

    junk = parse_ack(_wrap_response(_status_plaintext(117, "0000" + "ff" + "00")), MC, UUID)
    check("an impossible percentage is refused", "battery_percent" in junk, False)

    aa = parse_ack(_wrap_response(_status_plaintext(21, "1c02" + "1e02")), MC, UUID)
    check("an AA lock still reads volts", aa.get("wakeup_voltage"), 0x021C)
    check("and its start voltage", aa.get("start_voltage"), 0x021E)
    check("and reports no percentage", "battery_percent" in aa, False)


def test_mangled_lock_id_is_recognised() -> None:
    """A lock id that has been through a float is detected, a real one is not.

    Home Assistant's YAML editor rounds an unquoted all-digit id above 2**53,
    so the digits are gone before the integration runs. Reported on #10.
    """
    print("mangled lock id")
    check("scientific notation", bool(_MANGLED_ID.match("2.5002100303347123e+23")), True)
    check("plain decimal", bool(_MANGLED_ID.match("250021003033471.5")), True)
    # The dot is what makes this safe: no real id has one, including ids that
    # are all digits and ids whose hex happens to end in something like "e1".
    check("an all-digit id", bool(_MANGLED_ID.match("250021003033471231363531")), False)
    check("a hex id", bool(_MANGLED_ID.match("2d0023003030471333363838")), False)
    check("a hex id ending in e1", bool(_MANGLED_ID.match("250021003033471231363e1")), False)


def test_capabilities() -> None:
    """Frame variant selection per hardware generation."""
    print("capability dispatch")
    # PGD628FN — this account's locks.
    caps = resolve_capabilities({"mod": "PGD628FN"}, lock_type=21)
    check("PGD628FN uses 0x22", caps.cmd_code, "22")
    check("PGD628FN is not Vision", caps.is_vision, False)
    check("PGD628FN has no timestamp path", caps.supports_timestamp, False)
    # PGD728FG25 — the WiFi-native lock from issue #2.
    caps82 = resolve_capabilities({"mod": "PGD728FG25"}, lock_type=124)
    check("PGD728FG25 uses 0x52", caps82.cmd_code, "52")
    check("PGD728FG25 uses timestamp", caps82.supports_timestamp, True)
    # PGD728FN21 — the 500-group password layout.
    check("PGD728FN21 is 500-group",
          LockCapabilities(lock_type=129).supports_500_group_password, True)
    # PGI301 is an 0x52 lock explicitly excluded from the timestamp path.
    check("PGI301 excluded from timestamp",
          LockCapabilities(lock_type=121).supports_timestamp, False)
    # Unknown model falls back the way the app does.
    check("unknown model falls back to type 1",
          resolve_capabilities({"mod": "PGD999XX"}).lock_type, 1)
    check("fallback uses 0x22", resolve_capabilities({"mod": "PGD999XX"}).cmd_code, "22")


def _wrap_response(plaintext_hex: str, cmd_type: str = "0A93") -> str:
    """Build a synthetic lock response frame around an AES-encrypted payload."""
    remainder = (len(plaintext_hex) // 2) % 16
    padded = plaintext_hex + ("" if remainder == 0 else "00" * (16 - remainder))
    enc = AES.new(derive_aes_key(MC, UUID), AES.MODE_ECB).encrypt(bytes.fromhex(padded))
    total = len(enc) + 8
    body = (
        bytes([0xA1, 0xB2, 0xC3, 0xD4])
        + bytes([total % 256, total // 256])
        + bytes.fromhex(cmd_type)
        + enc
    )
    return (body + bytes([crc8_lockly(body)])).hex().upper()


def test_native_auto_lock_frames() -> None:
    """Regression coverage for the 0x12 and 0x19 review findings."""
    print("native Auto-Lock frames")
    enc_mc = encrypt_master_code(MC, UUID)

    automation = decrypt_frame(
        build_set_auto_lock_cmd(MC, UUID, 1, False, NONCE), MC, UUID
    )
    expected = "12" + "08" + enc_mc + "0100" + "00" + NONCE
    check("Automation time is LE16", automation[:len(expected)], expected)

    no_flag = decrypt_frame(
        build_set_auto_lock_cmd(
            MC, UUID, 1, False, NONCE, include_check_door_sensor=False
        ),
        MC, UUID,
    )
    expected = "12" + "08" + enc_mc + "0100" + NONCE
    check("conditional sensor flag can be omitted", no_flag[:len(expected)], expected)

    check("enable normalizes upper nibble", enable_auto_lock_in_settings(0xF2), 0x0A)
    check("disable normalizes upper nibble", disable_auto_lock_in_settings(0xFA), 0x02)

def test_query_pwd_frame() -> None:
    """The 0x93 credential-list request layout."""
    print("query passwords frame (0x93)")
    enc_mc = encrypt_master_code(MC, UUID)
    plaintext = decrypt_frame(build_query_pwd_cmd(MC, UUID, 0, NONCE), MC, UUID)
    expected = "93" + "08" + enc_mc + "00" + NONCE
    check("plaintext prefix", plaintext[:len(expected)], expected)
    # Page index is a hex field, so page 10 is "0a", not "10".
    page10 = decrypt_frame(build_query_pwd_cmd(MC, UUID, 10, NONCE), MC, UUID)
    check("page index is hex", page10[20:22], "0A")


def test_pwd_list_parsing() -> None:
    """Credential entries, including the host slot's missing schedule block."""
    print("password list parsing")
    host = "01" + "06" + "090800070908" + "00"          # slot 0, no schedule
    guest = "02" + "04" + "01020304" + "07" + "0" * 20  # slot 7, with schedule
    header = "00" + "01" + "01" + "02" + "02"           # ok, 1 page, page 1, 2 creds
    parsed = parse_pwd_list_ack(_wrap_response(header + host + guest), MC, UUID)

    check("parsed", parsed is not None, True)
    if not parsed:
        return
    check("total credentials", parsed["total"], 2)
    check("is_end", parsed["is_end"], True)
    check("entry count", len(parsed["entries"]), 2)
    check("host slot id", parsed["entries"][0]["pwd_id"], 0)
    check("host password decoded", parsed["entries"][0]["password"], "980798")
    check("guest slot id", parsed["entries"][1]["pwd_id"], 7)
    check("guest password decoded", parsed["entries"][1]["password"], "1234")
    check("host_password_from picks slot 0",
          host_password_from(parsed["entries"]), "980798")
def test_pwd_list_overrun_returns_none() -> None:
    """A frame whose fields run past the block must not crash or half-parse.

    A PGD728FN credential frame overran the walker and raised ValueError in
    a user's log. Returning None keeps the caller on the cloud-password
    fallback; a partial, misaligned parse would build a rejected unlock."""
    print("password list overrun")
    header = "00" + "01" + "01" + "01" + "01"      # claims 1 credential
    entry = "01" + "20" + "01020304"               # pwd_size 0x20 overruns
    parsed = parse_pwd_list_ack(_wrap_response(header + entry), MC, UUID)
    check("returns None, no crash or half-parse", parsed, None)




def test_pwd_list_ignores_padding() -> None:
    """Zero padding must not become a phantom slot-0 credential."""
    print("password list padding")
    # One short entry, so the AES block leaves >10 bytes of zero padding.
    header = "00" + "01" + "01" + "01" + "01"
    entry = "01" + "04" + "01020304" + "00"
    parsed = parse_pwd_list_ack(_wrap_response(header + entry), MC, UUID)
    check("exactly one entry", len(parsed["entries"]) if parsed else -1, 1)
    check("password is real", parsed["entries"][0]["password"] if parsed else "", "1234")


def test_user_type_2_has_no_schedule() -> None:
    """user_type 2 skips the schedule block, like the host does.

    Getting this wrong swallows 10 bytes of the following entry and misaligns
    every credential after it — which is how a real lock reporting slots
    [0, 1, 7] came back as [0, 1] with duplicates.
    """
    print("user_type 2 skips schedule")
    host = "01" + "06" + "090800070908" + "00"           # slot 0, no schedule
    utype2 = "02" + "04" + "01020304" + "03"             # user_type 2, no schedule
    normal = "01" + "04" + "05060708" + "07" + "F" * 20  # slot 7, with schedule
    header = "00" + "01" + "01" + "03" + "03"
    parsed = parse_pwd_list_ack(_wrap_response(header + host + utype2 + normal), MC, UUID)

    check("parsed", parsed is not None, True)
    if not parsed:
        return
    slots = [e["pwd_id"] for e in parsed["entries"]]
    check("all three slots, in order", slots, [0, 3, 7])
    check("user_type 2 password", parsed["entries"][1]["password"], "1234")
    check("trailing entry still aligned", parsed["entries"][2]["password"], "5678")


def test_no_passwords_sentinel() -> None:
    """The NO_PASSWOED frame is a valid empty answer, not a parse failure."""
    print("no-passwords sentinel")
    parsed = parse_pwd_list_ack("a1b2c3d40a000c11019a", MC, UUID)
    check("recognised", parsed is not None, True)
    check("no entries", parsed["entries"] if parsed else None, [])
    check("host password is None", host_password_from([]), None)


def test_rejection_is_not_parsed_as_data() -> None:
    """A lock rejection must not be mistaken for a credential list."""
    print("rejection handling")
    check("FF rejection returns None",
          parse_pwd_list_ack("A1B2C3D40A000C93FF98", MC, UUID), None)


def test_email_masking() -> None:
    """Debug logs get pasted into public issues, so the address must not be in them."""
    print("account address masking")
    check("ordinary address", mask_email("dylanburr20@gmail.com"), "d***@gmail.com")
    check("domain kept for triage", mask_email("a@b.co").endswith("@b.co"), True)
    check("local part not recoverable",
          "ylanburr" in mask_email("dylanburr20@gmail.com"), False)
    check("no address", mask_email(""), "(unset)")
    check("None", mask_email(None), "(unset)")
    check("not an address still masked", mask_email("notanemail"), "n***")
    check("single-char local", mask_email("x@y.com"), "x***@y.com")
    check("plus-addressing hidden",
          mask_email("me+lockly@example.com"), "m***@example.com")


def test_status_nack_is_not_data() -> None:
    """A bare error byte from the lock is a failure, not a status frame.

    This is the path that once hid a lock sitting stateless for hours: the
    misaligned payload was reported as a byte count at DEBUG, so nothing
    upstream could tell a refused query from a lost one.
    """
    print("status NACK handling")
    # 1-byte AES payload — the lock answered with an error code, not a status
    # block.  Anything but {} here would be a status dict built from garbage.
    check("NACK returns empty", parse_ack("A1B2C3D40A000C1EFF98", MC, UUID), {})
    check("a real status frame still parses",
          bool(parse_ack("A1B2C3D429000A1E95A9B99DCBC5945E531B5EB4A643BA93BE5696D79B9791D9"
                         "392AC7509E8BB800A2", MC, UUID)), True)
    check("error byte is named",
          describe_ble_error("FF"),
          "wrong password — the lock rejected the credential in the command")
    check("unknown error still described",
          describe_ble_error("A7"), "unknown lock error")


def test_log_command_selection() -> None:
    """Which access-log command a lock uses, and its record width."""
    print("access log command selection")
    pgd628fn = resolve_capabilities({"mod": "PGD628FN", "fwv": "4.03.15"}, lock_type=21)
    check("PGD628FN 4.03.15 is log120", pgd628fn.supports_log_120, True)
    check("uses 0x78", pgd628fn.log_cmd_code, "78")
    check("22-char records", pgd628fn.log_record_chars, 22)

    # The gate is >= 4.03.10 and < 8.00.00; either side falls back.
    below = resolve_capabilities({"mod": "PGD628FN", "fwv": "4.03.09"}, lock_type=21)
    above = resolve_capabilities({"mod": "PGD628FN", "fwv": "8.00.01"}, lock_type=21)
    check("below the gate falls back", below.log_cmd_code, "4")
    check("above the gate falls back", above.log_cmd_code, "4")
    check("fallback uses 20-char records", below.log_record_chars, 20)

    # An unparseable version must fail closed, not guess.
    unknown = resolve_capabilities({"mod": "PGD628FN", "fwv": "not-a-version"}, lock_type=21)
    check("unparseable version fails closed", unknown.supports_log_120, False)


def test_log_record_parsing() -> None:
    """Decode access-log records read from the lock."""
    print("access log record parsing")
    caps = resolve_capabilities({"mod": "PGD628FN", "fwv": "4.03.15"}, lock_type=21)
    # Header byte, then two 11-byte records:
    #   date(6) | open_type(1) | slot(2 LE) | record_id(2 LE)
    # Each date component is the decimal value written in hex, so 2026-08-25
    # 09:30:15 is 1a 08 19 09 1e 0f — not the BCD-looking 26 08 25 09 30 15.
    header = "00"
    rec1 = "1A0819091E0F" + "0B" + "0700" + "6F55"   # 2026-08-25 09:30:15
    rec2 = "1A08190A0F00" + "2E" + "0100" + "7055"   # 2026-08-25 10:15:00
    parsed = parse_log_ack(_wrap_response(header + rec1 + rec2, "0A78"), MC, UUID, caps)

    check("parsed", parsed is not None, True)
    if not parsed:
        return
    check("two records", len(parsed), 2)
    check("slot decoded", parsed[0]["pid"], 7)
    check("open type decoded", parsed[0]["co"], "11")
    check("record id decoded (LE)", parsed[0]["id"], 0x556F)
    check("second slot", parsed[1]["pid"], 1)
    stamp = datetime.fromtimestamp((parsed[0]["tm"] or 0) / 1000)
    check("timestamp decodes to the packed date",
          stamp.strftime("%Y-%m-%d %H:%M:%S"), "2026-08-25 09:30:15")
    check("records ordered as received", parsed[1]["tm"] > parsed[0]["tm"], True)


def test_log_no_credential_sentinel() -> None:
    """An all-ones slot means "no credential", not slot 65535.

    Auto-lock and door events carry this; reporting them as a numbered slot
    makes a "last access" sensor claim a person was involved when none was.
    """
    print("access log no-credential sentinel")
    caps = resolve_capabilities({"mod": "PGD628FN", "fwv": "4.03.15"}, lock_type=21)
    sentinel = "1A0819091E0F" + "2A" + "FFFF" + "6F55"   # slot 0xFFFF
    real = "1A08190A0F00" + "0B" + "0700" + "7055"       # slot 7
    parsed = parse_log_ack(_wrap_response("00" + sentinel + real, "0A78"), MC, UUID, caps)

    check("parsed", parsed is not None, True)
    if not parsed:
        return
    check("sentinel slot becomes None", parsed[0]["pid"], None)
    check("real slot preserved", parsed[1]["pid"], 7)


def test_log_padding_terminates() -> None:
    """Zero padding after the last record must not become a bogus entry."""
    print("access log padding")
    caps = resolve_capabilities({"mod": "PGD628FN", "fwv": "4.03.15"}, lock_type=21)
    one = "1A0819091E0F" + "0B" + "0700" + "6F55"
    parsed = parse_log_ack(_wrap_response("00" + one, "0A78"), MC, UUID, caps)
    check("exactly one record", len(parsed) if parsed is not None else -1, 1)


def test_paging_log_frame() -> None:
    """The paged, date-bounded log query — used where the bulk read is too big."""
    print("paged log frame (0x7C)")
    caps = resolve_capabilities({"mod": "PGD628FN", "fwv": "4.03.15"}, lock_type=21)
    check("PGD628FN uses 0x7C", caps.paging_log_cmd_code, "7C")
    check("PGD628FG25 uses 0x94",
          resolve_capabilities({"mod": "PGD628FG25"}, lock_type=127).paging_log_cmd_code, "94")

    enc_mc = encrypt_master_code(MC, UUID)
    unbounded = decrypt_frame(
        build_paging_log_cmd(MC, UUID, 0, None, None, NONCE, caps), MC, UUID
    )
    expected = (
        "7C08" + enc_mc
        + "FFFFFF" + "FFFFFF"        # both date bounds unlimited
        + "0000"                     # page index 0, little endian
        + "FFFFFFFFFF" + "FFFFFFFFFF"  # both time bounds unlimited
        + NONCE
    )
    check("unbounded request", unbounded[:len(expected)], expected)

    # A real lower bound replaces the sentinel with a packed date and time.
    start = int(datetime(2026, 8, 18, 9, 30).timestamp() * 1000)
    bounded = decrypt_frame(
        build_paging_log_cmd(MC, UUID, 3, start, None, NONCE, caps), MC, UUID
    )
    base = 4 + len(enc_mc)
    check("start date packed", bounded[base:base + 6], "1A0812")      # 26-08-18
    check("end date still unlimited", bounded[base + 6:base + 12], "FFFFFF")
    check("page index is little endian", bounded[base + 12:base + 16], "0300")
    check("start time packed", bounded[base + 16:base + 26], "1A0812091E")


def test_paged_log_over_an_exchange() -> None:
    """A hubless lock's log is read over the broker, a page at a time.

    senddata relays through a Secure LINK hub and refuses a hubless lock with
    cod=930, which is all the log read ever got from one (#16).
    """
    print("paged log over MQTT")
    caps = resolve_capabilities({"mod": "PGK728WRHK"}, lock_type=105)

    def record(date_digits: str, open_type: int, slot: int, rec_id: int) -> str:
        return (
            _digits_to_packed_hex(date_digits) + f"{open_type:02x}"
            + "".join(f"{(slot >> (8 * n)) & 0xFF:02x}" for n in range(4))
            + f"{rec_id & 0xFF:02x}{(rec_id >> 8) & 0xFF:02x}"
        )

    def page(total: int, current: int, records: list[str]) -> str:
        head = "".join(f"{v & 0xFF:02x}{(v >> 8) & 0xFF:02x}"
                       for v in (total, current, len(records)))
        return _wrap_response(head + "".join(records))

    pages = [
        page(2, 1, [record("261102153000", 2, 3, 41)]),
        page(2, 2, [record("261102160500", 1, 0xFFFFFFFF, 42)]),
    ]
    sent: list[str] = []

    async def exchange(frame_hex: str) -> str | None:
        sent.append(frame_hex)
        return pages[len(sent) - 1] if len(sent) <= len(pages) else None

    lock = {"ID": UUID, "mc": MC, "blename": "PGK728WRHK0001", "hubid": ""}
    records = asyncio.run(api_query_lock_log_paged(
        None, "jwt", "a@b.com", b"k" * 24, lock, nonce=NONCE, caps=caps,
        exchange=exchange,
    ))
    check("both pages are read", len(sent), 2)
    check("and every record returned", [r["id"] for r in records], [41, 42])
    check("the slot is kept", records[0]["pid"], 3)
    check("and the no-credential sentinel becomes None", records[1]["pid"], None)
    position_at = 4 + len(encrypt_master_code(MC, UUID)) + 12
    check("the first request asks for record 1, as the app does",
          decrypt_frame(sent[0], MC, UUID)[position_at:][:4], "0100")
    check("the next continues from the lock's position plus one",
          decrypt_frame(sent[1], MC, UUID)[position_at:][:4], "0200")

    async def silent(_frame_hex: str) -> str | None:
        return None

    check("no reply means no records, not an error",
          asyncio.run(api_query_lock_log_paged(
              None, "jwt", "a@b.com", b"k" * 24, lock, caps=caps, exchange=silent,
          )), None)


def test_paged_log_like_the_app() -> None:
    """Paging, time zone and record layout as the app does them (#16, #10)."""
    print("paged log: time zone, window, layout, retries")
    from datetime import timedelta, timezone

    check("tz +11:00 is read", lock_timezone({"tz": "+11:00"}), timezone(timedelta(hours=11)))
    check("tz -05:30 is read", lock_timezone({"tz": "-05:30"}),
          timezone(-timedelta(hours=5, minutes=30)))
    check("a missing tz means local time", lock_timezone({}), None)
    check("an unreadable one too", lock_timezone({"tz": "Hobart"}), None)

    aedt = timezone(timedelta(hours=11))
    now = datetime(2026, 12, 8, 20, 15, tzinfo=aedt)
    start, end = paging_window(aedt, now)
    check("the window starts at midnight six days ago, lock time",
          datetime.fromtimestamp(start / 1000, aedt), datetime(2026, 12, 2, tzinfo=aedt))
    check("and ends at the last moment of today",
          datetime.fromtimestamp(end / 1000, aedt),
          datetime(2026, 12, 8, 23, 59, 59, 999000, tzinfo=aedt))

    # Bounds are written in the lock's zone whatever zone HA runs in.
    caps = resolve_capabilities({"mod": "PGK728WRHK"}, lock_type=105)
    frame = decrypt_frame(
        build_paging_log_cmd(MC, UUID, 1, start, end, NONCE, caps, aedt), MC, UUID
    )
    base = 4 + len(encrypt_master_code(MC, UUID))
    check("start date in lock time", frame[base:base + 6], "1A0C02")       # 26-12-02
    check("end date in lock time", frame[base + 6:base + 12], "1A0C08")    # 26-12-08
    check("end time is 23:59", frame[base + 16 + 10:base + 16 + 20], "1A0C08173B")

    # 0x94 records split the four middle bytes into a 2-byte slot and a 2-byte
    # related user (Log148Cmd); 0x7C keeps one 4-byte slot (Log124Cmd).
    def page_ack(records: list[str], total: int = 1, current: int = 1) -> str:
        head = "".join(f"{v & 0xFF:02x}{(v >> 8) & 0xFF:02x}"
                       for v in (total, current, len(records)))
        return _wrap_response(head + "".join(records))

    rec = _digits_to_packed_hex("261208101500") + "5c" + "03000100" + "2a00"
    as94 = parse_paging_log_ack(page_ack([rec]), MC, UUID, "94")["records"][0]
    as7c = parse_paging_log_ack(page_ack([rec]), MC, UUID, "7C")["records"][0]
    check("0x94: the slot is two bytes", as94["pid"], 3)
    check("0x94: the related user is the next two", as94.get("related_user"), 1)
    check("0x7C: the slot is all four", as7c["pid"], 0x00010003)
    check("the record id is read", as94["id"], 42)
    check("the time is read in the lock's zone",
          parse_paging_log_ack(page_ack([rec]), MC, UUID, "94", aedt)["records"][0]["tm"],
          int(datetime(2026, 12, 8, 10, 15, tzinfo=aedt).timestamp() * 1000))

    # A page that does not arrive is asked for once more, and a record that
    # appears on two pages is kept once.
    def r(n: int) -> str:
        return _digits_to_packed_hex(f"2612081015{n:02d}") + "2a" + "ffff0000" + f"{n:02x}00"

    replies = [None, page_ack([r(1), r(2)], 3, 2), page_ack([r(2), r(3)], 3, 3)]
    sent: list[str] = []

    async def flaky(frame_hex: str) -> str | None:
        sent.append(frame_hex)
        return replies[len(sent) - 1]

    lock = {"ID": UUID, "mc": MC, "blename": "PGK728WRHK0001", "hubid": "", "tz": "+11:00"}
    records = asyncio.run(api_query_lock_log_paged(
        None, "jwt", "a@b.com", b"k" * 24, lock, start, end, NONCE, caps, exchange=flaky,
    ))
    check("a missing page is retried", len(sent), 3)
    check("every record once", [x["id"] for x in records], [1, 2, 3])
    check("an auto lock has no slot", records[0]["pid"], None)


def test_lock_clock_across_daylight_saving() -> None:
    """A lock's ``tz`` can be left on the other season's offset (#10)."""
    print("lock time zone: daylight saving")
    from datetime import timedelta, timezone
    from zoneinfo import ZoneInfo

    from homeassistant.util import dt as dt_util

    def ms(*args, tz) -> int:
        return int(datetime(*args, tzinfo=tz).timestamp() * 1000)

    def read(tz: str, digits: str) -> int:
        """The epoch time of a record whose lock clock showed ``digits``."""
        rec = _digits_to_packed_hex(digits) + "04" + "ffff0000" + "2a00"
        ack = _wrap_response("010001000100" + rec)
        return parse_paging_log_ack(
            ack, MC, UUID, "94", lock_timezone({"tz": tz}))["records"][0]["tm"]

    est = timezone(timedelta(hours=-5))
    edt = timezone(timedelta(hours=-4))
    original = dt_util.DEFAULT_TIME_ZONE
    try:
        dt_util.set_default_time_zone(ZoneInfo("America/New_York"))
        # The lock clock and the app both said 23:04 when the door was opened.
        check("a summer offset in winter", read("-4:00", "261223230445"),
              ms(2026, 12, 23, 23, 4, 45, tz=est))
        check("the right offset in winter", read("-5:00", "261223230445"),
              ms(2026, 12, 23, 23, 4, 45, tz=est))
        check("a winter offset in summer", read("-5:00", "260723230445"),
              ms(2026, 7, 23, 23, 4, 45, tz=edt))
        check("a lock in another zone keeps its offset",
              lock_timezone({"tz": "+10:00"}), timezone(timedelta(hours=10)))
        start, end = paging_window(
            lock_timezone({"tz": "-4:00"}), datetime(2026, 12, 23, 23, 30, tzinfo=est))
        check("the query's range is in local days", (start, end),
              (ms(2026, 12, 17, tz=est), ms(2026, 12, 24, tz=est) - 1))

        dt_util.set_default_time_zone(ZoneInfo("Australia/Hobart"))
        check("the same south of the equator", read("+11:00", "260723101500"),
              ms(2026, 7, 23, 10, 15, tz=timezone(timedelta(hours=10))))

        dt_util.set_default_time_zone(ZoneInfo("Australia/Brisbane"))
        check("no daylight saving, nothing to correct", read("+10:00", "261223101500"),
              ms(2026, 12, 23, 10, 15, tz=timezone(timedelta(hours=10))))
        check("and +11:00 is another zone there",
              lock_timezone({"tz": "+11:00"}), timezone(timedelta(hours=11)))
    finally:
        dt_util.set_default_time_zone(original)


def test_open_type_labels() -> None:
    """Readable names for access-log event types, raw code when unknown."""
    print("open type labels")
    check("keypad unlock", describe_open_type("2"), "keypad")
    # 4 is the thumb-turn ("Unlocked Manually"); the key is 83 (#16).
    check("4 is a manual unlock", describe_open_type("4"), "unlocked manually")
    check("83 is the physical key", describe_open_type("83"), "physical key")
    check("low battery", describe_open_type("8"), "low battery")
    check("one-time code", describe_open_type("21"), "one-time code")
    # The codes a Visage logs around every entry, unnamed until 0.7.19.
    check("42 auto lock", describe_open_type("42"), "auto lock")
    check("82 door opening", describe_open_type("82"), "door sensor opening")
    check("92 face", describe_open_type("92"), "face (Visage ID)")
    check("117 door closing", describe_open_type("117"), "door sensor closing")
    # Codes whose label the app computes elsewhere pass through rather than
    # being guessed at.
    check("an unresolved code passes through", describe_open_type("95"), "type 95")
    check("as does one beyond the table", describe_open_type("999"), "type 999")
    check("missing code", describe_open_type(None), "unknown")


def test_credential_dedupe() -> None:
    """A re-requested page must not double every credential.

    Observed on real hardware: a lock holding 4 credentials reported 8, the
    same four twice, because its page counters read as "there is more" when the
    whole list had already arrived.
    """
    print("credential dedupe")
    page = [
        {"user_type": 2, "pwd_id": 0, "password": "980798"},
        {"user_type": 3, "pwd_id": 1, "password": "111111"},
        {"user_type": 3, "pwd_id": 4, "password": "222222"},
        {"user_type": 3, "pwd_id": 29, "password": "333333"},
    ]
    merged = dedupe_credentials(page + page)
    check("duplicated page collapses", len(merged), 4)
    check("slots preserved in order", [e["pwd_id"] for e in merged], [0, 1, 4, 29])
    check("host still resolvable", host_password_from(merged), "980798")
    check("a genuinely distinct slot survives",
          len(dedupe_credentials(page + [{"user_type": 3, "pwd_id": 9, "password": "9"}])), 5)


def test_operator_resolution() -> None:
    """Resolving who triggered an access event from the credential slot.

    Keypad and fingerprint events carry an empty ``na``, so the only identifying
    field is ``pid``.  Slot numbers are namespaced per credential type, so the
    same slot can map to two users and must not be guessed.
    """
    print("operator resolution")
    resolve = LocklyCoordinator._resolve_operator

    # Garage side door: one fingerprint at slot 7, one passcode at slot 1.
    lock = {"usrarr": [
        {"dutype": "F", "pid": 7, "fn": "Pat", "ln": ""},
        {"dutype": "P", "pid": 1, "fn": "Holly", "ln": "Forck"},
    ]}
    check("fingerprint slot resolves", resolve(lock, {"na": "", "pid": 7})[0], "Pat")
    check("passcode slot resolves", resolve(lock, {"na": "", "pid": 1})[0], "Holly Forck")
    check("an explicit na wins", resolve(lock, {"na": "Someone", "pid": 7})[0], "Someone")
    check("unknown slot is unresolved", resolve(lock, {"na": "", "pid": 99})[0], None)

    # Front Door: slot 1 exists as both a fingerprint and a passcode.
    ambiguous = {"usrarr": [
        {"dutype": "F", "pid": 1, "fn": "Pat", "ln": ""},
        {"dutype": "P", "pid": 1, "fn": "Holly", "ln": "Forck"},
    ]}
    name, candidates = resolve(ambiguous, {"na": "", "pid": 1})
    check("ambiguous slot is not guessed", name, None)
    check("ambiguous candidates reported", candidates, ["Holly Forck", "Pat"])


def main() -> int:
    for test in (
        test_unlock_plaintext,
        test_lock_differs_only_in_action,
        test_nonce_omitted_when_absent,
        test_82_cmd_host_frame,
        test_22_cmd_type_byte_unchanged,
        test_status_frame_unchanged,
        test_ack_parse_real_capture,
        test_lithium_battery_status,
        test_mangled_lock_id_is_recognised,
        test_capabilities,
        test_native_auto_lock_frames,
        test_query_pwd_frame,
        test_pwd_list_parsing,
        test_pwd_list_overrun_returns_none,
        test_pwd_list_ignores_padding,
        test_user_type_2_has_no_schedule,
        test_no_passwords_sentinel,
        test_rejection_is_not_parsed_as_data,
        test_status_nack_is_not_data,
        test_email_masking,
        test_log_command_selection,
        test_log_record_parsing,
        test_log_no_credential_sentinel,
        test_log_padding_terminates,
        test_paging_log_frame,
        test_paged_log_over_an_exchange,
        test_paged_log_like_the_app,
        test_lock_clock_across_daylight_saving,
        test_open_type_labels,
        test_credential_dedupe,
        test_operator_resolution,
    ):
        test()
    print()
    if _failures:
        print(f"{len(_failures)} check(s) failed: {', '.join(_failures)}")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
