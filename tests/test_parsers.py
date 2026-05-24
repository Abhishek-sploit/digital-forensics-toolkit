import unittest
from df_toolkit.utils import sha256_hash, webkit_timestamp_to_datetime


class TestUtils(unittest.TestCase):
    def test_sha256(self):
        self.assertEqual(
            sha256_hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )

    def test_webkit_ts(self):
        # Example: 13181133223000000 corresponds to 2019-03-14 07:13:43 (approx)
        dt = webkit_timestamp_to_datetime(13181133223000000)
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2019)
        self.assertEqual(dt.month, 3)
        self.assertEqual(dt.day, 14)


if __name__ == '__main__':
    unittest.main()