import asyncio
import sys
import types
import unittest


def load_scanner():
    """tools/username_scanner.py imports aiohttp at module level; aiohttp is not needed for these tests,
    so a minimal stand-in module is injected only if the real library is absent."""
    try:
        import aiohttp  # noqa: F401
    except ImportError:
        stub = types.ModuleType("aiohttp")
        stub.ClientError = type("ClientError", (Exception,), {})
        sys.modules["aiohttp"] = stub
    import importlib
    return importlib.import_module("tools.username_scanner")


class FakeContent:
    def __init__(self, data):
        self.data = data

    async def read(self, n):
        return self.data[:n]


class FakeResponse:
    def __init__(self, data, charset):
        self.content, self.charset = FakeContent(data), charset


class ScannerDecodeTests(unittest.TestCase):
    def test_unknown_charset_falls_back_to_utf8_instead_of_empty_page(self):
        scanner = load_scanner()
        text = asyncio.run(scanner.read_response(FakeResponse("héllo profile".encode(), "x-no-such-charset")))
        self.assertEqual(text, "héllo profile")

    def test_known_charset_and_replacement(self):
        scanner = load_scanner()
        self.assertEqual(asyncio.run(scanner.read_response(FakeResponse("é".encode("latin-1"), "latin-1"))), "é")
        self.assertEqual(asyncio.run(scanner.read_response(FakeResponse(b"\xff", None))), "\ufffd")


if __name__ == "__main__":
    unittest.main()
