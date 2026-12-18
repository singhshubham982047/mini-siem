import json
import os
import time
from pathlib import Path
from typing import Callable


class FileWatcher:
    """Watch a log file using persistent byte-offset checkpoints."""

    def __init__(
        self,
        file_path: str,
        callback: Callable[[str, str, int], bool],
        poll_interval: float = 1.0,
        checkpoint_path: str = "/collector_state/auth_log_checkpoint.json",
    ):
        self.file_path = Path(file_path)
        self.callback = callback
        self.poll_interval = poll_interval
        self.checkpoint_path = Path(checkpoint_path)
        self.running = False

    @staticmethod
    def _file_id(stat):
        return stat.st_dev, stat.st_ino

    def _load_checkpoint(self):
        try:
            with self.checkpoint_path.open("r", encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return None
        except (json.JSONDecodeError, OSError) as exc:
            raise RuntimeError(
                f"Cannot read checkpoint {self.checkpoint_path}: {exc}"
            ) from exc

    def _save_checkpoint(self, file_id, offset):
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.checkpoint_path.with_suffix(".tmp")

        with temp_path.open("w", encoding="utf-8") as f:
            json.dump(
                {
                    "device": file_id[0],
                    "inode": file_id[1],
                    "offset": offset,
                },
                f,
            )
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_path, self.checkpoint_path)

    def _process_one_line(self, log_file, file_id):
        """Process one complete line; return True if progress was committed."""
        line_start = log_file.tell()
        raw_bytes = log_file.readline()

        if not raw_bytes:
            return False

        # Never process a partial line.
        if not raw_bytes.endswith(b"\n"):
            log_file.seek(line_start)
            return False

        raw_line = raw_bytes.rstrip(b"\r\n").decode(
            "utf-8", errors="replace"
        )

        if raw_line:
            try:
                success = self.callback(
                    raw_line,
                    f"{file_id[0]}:{file_id[1]}",
                    line_start,
                )
            except Exception as exc:
                print(f"Callback failed; checkpoint not advanced: {exc}")
                log_file.seek(line_start)
                return False

            if success is False:
                log_file.seek(line_start)
                return False

        self._save_checkpoint(file_id, log_file.tell())
        return True

    def start(self):
        if not self.file_path.exists():
            raise FileNotFoundError(f"Log file not found: {self.file_path}")

        self.running = True
        log_file = None
        current_id = None
        offset = 0
        checkpoint = self._load_checkpoint()
        rotation_pending = False

        try:
            while self.running:
                try:
                    path_stat = self.file_path.stat()
                except FileNotFoundError:
                    # Keep the old descriptor open in case it has unread data.
                    if log_file is None:
                        time.sleep(self.poll_interval)
                        continue
                    rotation_pending = True
                    path_stat = None

                if path_stat is not None:
                    path_id = self._file_id(path_stat)

                    if log_file is None:
                        log_file = self.file_path.open("rb")
                        current_id = path_id

                        if checkpoint is not None:
                            saved_id = (
                                checkpoint.get("device"),
                                checkpoint.get("inode"),
                            )
                            saved_offset = int(checkpoint.get("offset", 0))

                            if (
                                saved_id == current_id
                                and 0 <= saved_offset <= path_stat.st_size
                            ):
                                offset = saved_offset
                            else:
                                offset = 0
                        else:
                            offset = 0

                        log_file.seek(offset)
                        print(
                            f"Watching {self.file_path} "
                            f"from byte offset {offset}"
                        )

                    elif path_id != current_id:
                        # Drain the old file before switching to the new one.
                        rotation_pending = True

                if log_file is not None:
                    # If the current file was truncated, reset to its start.
                    try:
                        current_stat = os.fstat(log_file.fileno())
                    except OSError:
                        current_stat = None

                    if (
                        current_stat is not None
                        and current_stat.st_size < log_file.tell()
                    ):
                        log_file.seek(0)
                        offset = 0
                        print("Log truncation detected; restarting from start")

                    previous_offset = log_file.tell()
                    progressed = self._process_one_line(log_file, current_id)
                    offset = log_file.tell()

                    if progressed:
                        checkpoint = {
                            "device": current_id[0],
                            "inode": current_id[1],
                            "offset": offset,
                        }
                        continue

                    # At EOF (or a partial line), switch only after draining
                    # the old descriptor. For a partial line, wait for growth.
                    if rotation_pending:
                        try:
                            current_size = os.fstat(log_file.fileno()).st_size
                        except OSError:
                            current_size = previous_offset

                        if current_size <= previous_offset:
                            try:
                                new_stat = self.file_path.stat()
                            except FileNotFoundError:
                                time.sleep(self.poll_interval)
                                continue

                            if self._file_id(new_stat) != current_id:
                                log_file.close()
                                log_file = self.file_path.open("rb")
                                current_id = self._file_id(new_stat)
                                offset = 0
                                log_file.seek(0)
                                rotation_pending = False
                                print(
                                    f"Rotated log detected; watching "
                                    f"new file from byte offset {offset}"
                                )
                                continue

                    time.sleep(self.poll_interval)

        finally:
            if log_file is not None:
                log_file.close()
            self.running = False

    def stop(self):
        self.running = False
