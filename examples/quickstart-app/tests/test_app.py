import unittest

from app import greeting


class TestGreeting(unittest.TestCase):
    def test_greeting(self):
        self.assertEqual(greeting("dev"), {"message": "Hello, dev!"})
        self.assertEqual(greeting(""), {"message": "Hello, world!"})


if __name__ == "__main__":
    unittest.main()
