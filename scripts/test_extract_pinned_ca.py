import base64
import hashlib
from pathlib import Path
import tempfile
import unittest

from extract_pinned_ca import digest, select, write_new, read_bundle, BEGIN, END


def pem(data):
    return BEGIN + b"\n" + base64.b64encode(data) + b"\n" + END + b"\n"


class ExtractTest(unittest.TestCase):
    def test_exact_member_and_receipt(self):
        data = b"synthetic target bytes"
        raw = b"# comment\n" + pem(b"other") + pem(data)
        der, r = select(raw, digest(raw), digest(data), hashlib.sha1(data).hexdigest())
        self.assertEqual(der, data)
        self.assertEqual(r["memberIndex"], 2)
        self.assertEqual(r["memberCount"], 2)
        self.assertEqual(r["trustStatus"], "NOT_ESTABLISHED")
        self.assertEqual(r["certificateValidation"], "NOT_PERFORMED")

    def test_wrong_pins_and_ambiguous_or_malformed_input(self):
        data = b"target"
        sha1 = hashlib.sha1(data).hexdigest()
        raw = pem(data)
        for bundle_pin, cert_pin, legacy in [("0"*64, digest(data), sha1), (digest(raw), "0"*64, sha1), (digest(raw), digest(data), "0"*40)]:
            with self.assertRaises(ValueError):
                select(raw, bundle_pin, cert_pin, legacy)
        for bad in (raw+raw, raw+b"garbage", raw+BEGIN, raw+BEGIN+b"\n!\n"+END):
            with self.assertRaises(ValueError):
                select(bad, digest(bad), digest(data), sha1)

    def test_no_overwrite_and_regular_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"certificate.der"
            write_new(p, b"first")
            self.assertEqual(read_bundle(p), b"first")
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                write_new(p, b"second")
            self.assertEqual(p.read_bytes(), b"first")
            link = Path(tmp)/"symlink"
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                read_bundle(link)


if __name__ == "__main__":
    unittest.main()
