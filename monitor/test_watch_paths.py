import datetime
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from watch_paths import known_daemon, probe, registrations


class WatchChecks(unittest.TestCase):
    def test_log_requires_current_complete_registration(self):
        start = datetime.datetime(2026,12,19,16,25,48).timestamp()
        prefix = "2026-12-19 16:25:48,741 [INFO] FSWatcher: "
        log = "\n".join(prefix + msg for msg in [
            "watch path does not exist, skipping: /two", "monitoring /one", "started (1 paths)"])
        paths = ["/one","/two"]
        self.assertEqual(registrations(log,start,paths),{"/one"})
        self.assertIsNone(registrations(log,start+3,paths))
        self.assertIsNone(registrations(log,start,paths + ["/three"]))
        self.assertIsNone(registrations(log.split("\n",1)[1],start,paths))
        self.assertIsNone(registrations(log+"\n"+prefix+"stopped",start,paths))

    def test_daemon_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp).resolve()
            dev = home / ".local/share/sentinel-dev/0.14.0.dev2/venv/bin/sentinel"
            dev.parent.mkdir(parents=True)
            dev.touch()
            self.assertTrue(known_daemon(home,dev))
            other = home / "sentinel"
            other.touch()
            self.assertFalse(known_daemon(home,other))
            dev.unlink()
            dev.symlink_to(other)
            self.assertFalse(known_daemon(home,dev))

    def test_path_states(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample"
            self.assertEqual(probe(path),"missing")
            path.touch()
            self.assertEqual(probe(path),"readable")
            with patch("watch_paths.os.access",return_value=False):
                self.assertEqual(probe(path),"denied")
            link = Path(temp) / "link"
            link.symlink_to(Path(temp) / "absent")
            self.assertEqual(probe(link),"broken")


if __name__ == "__main__":
    unittest.main()
