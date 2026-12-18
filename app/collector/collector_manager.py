import hashlib

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.collector.file_watcher import FileWatcher
from app.database.models import Event
from app.database.repository import EventRepository
from app.detection.engine import DetectionEngine
from app.parser.auth_parser import AuthLogParser


def make_ingestion_key(
    log_source_id: int,
    file_id: str,
    offset: int,
) -> str:
    identity = f"{log_source_id}:{file_id}:{offset}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


class CollectorManager:
    """Connect the file watcher, parser, database, and detection engine."""

    def __init__(
        self,
        db: Session,
        file_path: str,
        log_source_id: int,
    ):
        self.db = db
        self.file_path = file_path
        self.log_source_id = log_source_id

        self.watcher = FileWatcher(
            file_path=file_path,
            callback=self.process_log_line,
            poll_interval=0.5,
        )

    def process_log_line(
        self,
        raw_log: str,
        file_id: str,
        offset: int,
    ) -> bool:
        """Process a log line and report whether it was handled successfully."""

        print(f"\nNew log: {raw_log}")

        # 1. Parse the log
        try:
            parsed_event = AuthLogParser.parse(raw_log)
        except Exception as exc:
            print(f"Parser error; line will be retried: {exc}")
            return False

        if parsed_event is None:
            print("Log ignored: unsupported format")
            return True

        print(
            f"Parsed event: "
            f"{parsed_event['event_type']} | "
            f"{parsed_event['action']} | "
            f"user={parsed_event['username']} | "
            f"src_ip={parsed_event['src_ip']}"
        )

        # 2. Generate a stable identity for this file record
        ingestion_key = make_ingestion_key(
            self.log_source_id,
            file_id,
            offset,
        )

        # 3. Store the event
        try:
            event = EventRepository.create(
                db=self.db,
                log_source_id=self.log_source_id,
                ingestion_key=ingestion_key,
                **parsed_event,
            )

        except IntegrityError as exc:
            self.db.rollback()

            if "uq_events_ingestion_key" not in str(exc.orig):
                print(f"Database error; line will be retried: {exc}")
                return False

            print("Duplicate log record found; retrieving stored event.")

            try:
                event = self.db.scalars(
                    select(Event).where(
                        Event.ingestion_key == ingestion_key
                    )
                ).first()

                if event is None:
                    print(
                        "Stored event could not be retrieved; "
                        "line will be retried."
                    )
                    return False

            except Exception as lookup_exc:
                self.db.rollback()
                print(
                    f"Could not retrieve stored event; "
                    f"line will be retried: {lookup_exc}"
                )
                return False

            print(f"Reusing stored event ID={event.id}.")

        except Exception as exc:
            self.db.rollback()
            print(f"Database error; line will be retried: {exc}")
            return False

        event_id = event.id
        print(f"Processing event ID={event_id}")

        # 4. Run detection
        try:
            alerts = DetectionEngine.process_event(
                db=self.db,
                event=event,
            )
        except Exception as exc:
            self.db.rollback()
            print(
                f"Detection error for event ID={event_id}; "
                f"line will be retried: {exc}"
            )
            return False

        # 5. Report generated alerts
        for alert in alerts:
            print("\n🚨 ALERT GENERATED")
            print(f"  Rule: {alert.rule_name}")
            print(f"  Severity: {alert.severity}")
            print(f"  Source IP: {alert.src_ip}")
            print(f"  Title: {alert.title}")

        return True

    def start(self):
        """Start collecting logs."""
        print(f"Starting collector for: {self.file_path}")
        self.watcher.start()

    def stop(self):
        """Stop collecting logs."""
        self.watcher.stop()
