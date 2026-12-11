"""Checks the Nitro enclave image's startup script and egress routes."""

import fnmatch
import json
import re
import subprocess
import unittest
from pathlib import Path

SERVER = Path(__file__).resolve().parents[2] / "prover/server"
ENTRYPOINT = (SERVER / "nitro/entrypoint.sh").read_text()
ROUTES = SERVER / "nitro/routes.sh"
DOWNLOADER = SERVER / "prover/common/key_downloader.go"


def routes(indexer=""):
    outcome = subprocess.run(
        ["sh", str(ROUTES), str(DOWNLOADER), indexer],
        capture_output=True,
        text=True,
        check=False,
    )
    return outcome.returncode, outcome.stdout, outcome.stderr


class NitroImageTests(unittest.TestCase):
    def test_routes_derive_the_key_host_from_the_downloader(self):
        host_name = re.search(
            r'defaultProvingKeysBaseURL\s*=\s*"https://([^"/]+)"',
            DOWNLOADER.read_text(),
        ).group(1)
        self.assertEqual(routes(), (0, f"127.0.0.2 {host_name} 443 8001\n", ""))

    def test_routes_reject_unsafe_indexer_urls(self):
        for url in (
            "http://indexer.example.com",
            "https://user:pass@indexer.example.com",
            "https://indexer.example.com/?api-key=x",
            "https://indexer.example.com/#x",
            "https://INDEXER.example.com",
            "https://indexer.example.com:0",
            "https://indexer.example.com:70000",
            "https://127.0.0.1",
            "https://indexer.example.com evil",
        ):
            with self.subTest(url=url):
                self.assertNotEqual(routes(url)[0], 0)

    def test_key_tmpfs_holds_every_served_key_and_the_largest_partial(self):
        size = int(re.search(r"^keys_mib=(\d+)$", ENTRYPOINT, re.M).group(1)) * 2**20
        patterns = re.findall(r"--serve '([^']+)'", ENTRYPOINT)
        lock = json.loads((SERVER / "prover/provingkeys/proving-keys.lock").read_text())
        served = [
            entry["size"]
            for name, entry in lock["keys"].items()
            if any(fnmatch.fnmatchcase(name.removesuffix(".key"), p) for p in patterns)
        ]
        self.assertTrue(served)
        self.assertLessEqual(sum(served) + max(served), size)
        self.assertFalse(
            any(fnmatch.fnmatchcase("batch_address-append_40_4999", p) for p in patterns)
        )

    def test_enclave_runs_the_nitro_tee_without_a_key_or_public_listener(self):
        self.assertIn("--tee nitro", ENTRYPOINT)
        self.assertNotIn("PROVER_API_KEY", ENTRYPOINT)
        self.assertNotIn("0.0.0.0", ENTRYPOINT)
        self.assertIn("ip link set lo up", ENTRYPOINT)
        dockerfile = (SERVER / "Dockerfile.nitro").read_text()
        stages = re.findall(r"^FROM \S+ AS (\S+)$", dockerfile, re.M)
        arms = re.search(r"case \$BACKEND in (.+?) esac", dockerfile).group(1)
        backends = re.findall(r"([\w-]+)\)", arms)
        self.assertEqual(backends, ["gnark", "aeglos-cpu"])
        self.assertTrue(all(backend in stages for backend in backends))


if __name__ == "__main__":
    unittest.main()
