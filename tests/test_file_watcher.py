import json
import threading
import time
from pathlib import Path

from app.collector.file_watcher import FileWatcher

TEST_DIR = Path("sample_logs")
TEST_FILE = TEST_DIR / "test-watcher.log"
CHECKPOINT = TEST_DIR / "test-watcher-checkpoint.json"


def main():
    TEST_DIR.mkdir(parents=True, exist_ok=True)
    TEST_FILE.write_bytes(b"Initial line\n")
    CHECKPOINT.unlink(missing_ok=True)

    received_lines = []
    received_event = threading.Event()

    def handle_line(line: str, file_id: str, offset: int) -> bool:
        print(f"Received at byte {offset}: {line}")
        received_lines.append((line, file_id, offset))
        if len(received_lines) >= 3:
            received_event.set()
        return True

    watcher = FileWatcher(
        file_path=str(TEST_FILE),
        callback=handle_line,
        poll_interval=0.1,
        checkpoint_path=str(CHECKPOINT),
    )

    watcher_thread = threading.Thread(target=watcher.start, daemon=True)
    watcher_thread.start()

    try:
        time.sleep(0.4)

        with TEST_FILE.open("ab") as log_file:
            log_file.write(b"New log line 1\n")
            log_file.write(b"New log line 2\n")
            log_file.flush()

        if not received_event.wait(timeout=3):
            raise RuntimeError(f"Timed out waiting for lines: {received_lines}")

        watcher.stop()
        watcher_thread.join(timeout=2)

        expected = ["Initial line", "New log line 1", "New log line 2"]
        actual = [item[0] for item in received_lines]

        if actual != expected:
            raise RuntimeError(f"Unexpected lines: {actual}")

        expected_offsets = [
            0,
            len(b"Initial line\n"),
            len(b"Initial line\nNew log line 1\n"),
        ]
        actual_offsets = [item[2] for item in received_lines]

        if actual_offsets != expected_offsets:
            raise RuntimeError(f"Unexpected offsets: {actual_offsets}")

        checkpoint = json.loads(CHECKPOINT.read_text(encoding="utf-8"))
        expected_final_offset = len(TEST_FILE.read_bytes())

        if checkpoint["offset"] != expected_final_offset:
            raise RuntimeError(f"Unexpected checkpoint: {checkpoint}")

        print("\nFile watcher test passed")
        print(f"Verified offsets: {actual_offsets}")
        print(f"Checkpoint offset: {checkpoint['offset']}")

    finally:
        watcher.stop()
        watcher_thread.join(timeout=2)
        TEST_FILE.unlink(missing_ok=True)
        CHECKPOINT.unlink(missing_ok=True)
        CHECKPOINT.with_suffix(".tmp").unlink(missing_ok=True)


if __name__ == "__main__":
    main()


def test_truncation_restarts_from_beginning():
    """The watcher should process new content after in-place truncation."""
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        log_path = root / "auth.log"
        checkpoint_path = root / "checkpoint.json"
        log_path.write_bytes(b"old-record\n")

        received = []
        new_record_seen = threading.Event()

        def callback(line, file_id, offset):
            received.append((line, offset))
            if line == "new":
                new_record_seen.set()
            return True

        watcher = FileWatcher(
            str(log_path),
            callback,
            poll_interval=0.02,
            checkpoint_path=str(checkpoint_path),
        )
        thread = threading.Thread(target=watcher.start, daemon=True)
        thread.start()

        try:
            deadline = time.time() + 2
            while not received and time.time() < deadline:
                time.sleep(0.02)

            # Truncate to a shorter record while retaining the same inode.
            with log_path.open("wb") as f:
                f.write(b"new\n")

            if not new_record_seen.wait(timeout=2):
                raise AssertionError(
                    f"Watcher did not process truncated content: {received}"
                )

            assert received[0][0] == "old-record"
            assert ("new", 0) in received
        finally:
            watcher.stop()
            thread.join(timeout=2)
            assert not thread.is_alive(), "Watcher thread did not stop"
