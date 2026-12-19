"""契约校验与字段映射的单元测试。"""

from __future__ import annotations

import unittest

from qsignt_deepsuki.protocol import (
    ProtocolError,
    from_upstream_response,
    parse_sign_request,
    to_upstream_payload,
    validate_cmd,
    validate_hex,
    validate_machine_id,
    validate_qimei,
    validate_seq,
    validate_uin,
)


class ValidateCmdTest(unittest.TestCase):
    def test_accepts_protocol_command(self):
        self.assertEqual(validate_cmd("wtlogin.trans_emp"), "wtlogin.trans_emp")

    def test_rejects_space_and_empty(self):
        for bad in ("", "a b", "cmd\n", "x" * 193, None, 1):
            with self.assertRaises(ProtocolError):
                validate_cmd(bad)


class ValidateSeqTest(unittest.TestCase):
    def test_masks_to_32_bits(self):
        self.assertEqual(validate_seq(4096), 4096)
        self.assertEqual(validate_seq(0x1_0000_0001), 1)

    def test_rejects_non_int(self):
        for bad in ("1", None, True, 1.5):
            with self.assertRaises(ProtocolError):
                validate_seq(bad)


class ValidateHexTest(unittest.TestCase):
    def test_lowercases(self):
        self.assertEqual(validate_hex("AABB"), "aabb")
        self.assertEqual(validate_hex(""), "")
        self.assertEqual(validate_hex(None), "")

    def test_rejects_odd_or_non_hex(self):
        for bad in ("abc", "zz", "0x11"):
            with self.assertRaises(ProtocolError):
                validate_hex(bad)

    def test_rejects_empty_when_required(self):
        with self.assertRaises(ProtocolError):
            validate_hex("", allow_empty=False)


class ValidateUinTest(unittest.TestCase):
    def test_defaults_to_zero(self):
        self.assertEqual(validate_uin(None), "0")
        self.assertEqual(validate_uin(""), "0")

    def test_accepts_number_and_string(self):
        self.assertEqual(validate_uin(10001), "10001")
        self.assertEqual(validate_uin("10001"), "10001")

    def test_rejects_non_decimal(self):
        for bad in ("-1", "1e5", "abc", "1" * 21, 2**64):
            with self.assertRaises(ProtocolError):
                validate_uin(bad)


class ValidateDeviceFieldsTest(unittest.TestCase):
    def test_machine_id(self):
        self.assertEqual(validate_machine_id(""), "")
        self.assertEqual(validate_machine_id("000102030405060708090A0B0C0D0E0F"),
                         "000102030405060708090a0b0c0d0e0f")
        with self.assertRaises(ProtocolError):
            validate_machine_id("abc")

    def test_qimei(self):
        self.assertEqual(validate_qimei(None), "")
        self.assertEqual(validate_qimei("qimei_01"), "qimei_01")
        with self.assertRaises(ProtocolError):
            validate_qimei("bad qimei")


class ParseSignRequestTest(unittest.TestCase):
    def test_full_request(self):
        parsed = parse_sign_request(
            {
                "cmd": "wtlogin.trans_emp",
                "seq": 1,
                "src": "00",
                "uin": 10001,
                "machine_id": "000102030405060708090a0b0c0d0e0f",
                "qimei": "qimei_01",
            }
        )
        self.assertEqual(parsed["cmd"], "wtlogin.trans_emp")
        self.assertEqual(parsed["uin"], "10001")
        self.assertEqual(parsed["src"], "00")

    def test_minimal_request_defaults(self):
        parsed = parse_sign_request({"cmd": "a.b", "seq": 0})
        self.assertEqual(parsed["uin"], "0")
        self.assertEqual(parsed["src"], "")
        self.assertEqual(parsed["machine_id"], "")
        self.assertEqual(parsed["qimei"], "")

    def test_missing_required_fields(self):
        with self.assertRaises(ProtocolError):
            parse_sign_request({"seq": 1})
        with self.assertRaises(ProtocolError):
            parse_sign_request({"cmd": "a.b"})

    def test_rejects_non_object(self):
        with self.assertRaises(ProtocolError):
            parse_sign_request(["cmd"])


class MappingTest(unittest.TestCase):
    def test_upstream_payload_drops_device_fields(self):
        parsed = parse_sign_request(
            {
                "cmd": "wtlogin.trans_emp",
                "seq": 7,
                "src": "AABB",
                "uin": "10001",
                "machine_id": "000102030405060708090a0b0c0d0e0f",
                "qimei": "qimei_01",
            }
        )
        payload = to_upstream_payload(parsed)
        self.assertEqual(
            payload,
            {"uin": "10001", "command": "wtlogin.trans_emp", "seq": 7, "body": "aabb"},
        )
        self.assertNotIn("machine_id", payload)
        self.assertNotIn("qimei", payload)

    def test_response_mapping(self):
        mapped = from_upstream_response(
            {"code": 0, "message": "", "value": {"sec_sign": "AABB", "sec_token": "", "sec_extra": "CCDD"}}
        )
        self.assertEqual(mapped, {"value": {"sign": "aabb", "token": "", "extra": "ccdd"}, "channel_requests": []})

    def test_response_error_code(self):
        with self.assertRaises(ProtocolError):
            from_upstream_response({"code": -1, "message": "签名失败: x", "value": {}})

    def test_response_empty_payload(self):
        with self.assertRaises(ProtocolError):
            from_upstream_response({"code": 0, "value": {"sec_sign": "", "sec_token": "", "sec_extra": ""}})

    def test_response_missing_value(self):
        with self.assertRaises(ProtocolError):
            from_upstream_response({"code": 0})


if __name__ == "__main__":
    unittest.main()
