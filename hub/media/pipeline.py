"""Heavy local queue binding and atomic, fenced render receipts."""

from hub.control.gate import ControlDenied
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import digest, parse
from .adapters import arguments, plan_ytdlp, plan_whisper, plan_ffmpeg
from .rights import Rights, hex_value


STEPS = ("ytdlp", "whisper", "ffmpeg")


def validate_job(payload):
    if (
        type(payload) is not dict
        or set(payload)
        != {
            "pipeline",
            "step",
            "rights_id",
            "range_key",
            "idempotency_key",
            "paid_inference",
        }
        or payload["pipeline"] != "media"
        or payload["step"] not in STEPS
        or not hex_value(payload["rights_id"], 32)
        or not isinstance(payload["range_key"], str)
        or not 64 <= len(payload["range_key"]) <= 96
        or not hex_value(payload["idempotency_key"], 64)
        or type(payload["paid_inference"]) is not int
        or payload["paid_inference"] != 0
    ):
        raise ControlDenied("invalid media job")


class Pipeline:
    def __init__(self, gateway, dispatcher, *, fakes=None):
        if gateway.store is not dispatcher.store:
            raise ValueError("media requires shared store")
        self.gateway = gateway
        self.store = gateway.store
        self.dispatcher = dispatcher
        if dispatcher.gateway is not None and dispatcher.gateway is not gateway:
            raise ValueError("media requires shared gateway")
        dispatcher.gateway = gateway
        self.rights = Rights(gateway)
        self.fakes = dict(fakes or {})
        with self.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS media_render (
                id TEXT PRIMARY KEY CHECK (length(id)=32),
                job_id TEXT NOT NULL UNIQUE,
                lease_token TEXT NOT NULL,
                step TEXT NOT NULL CHECK (step IN ('ytdlp','whisper','ffmpeg')),
                argv_sha256 TEXT NOT NULL,
                output_sha256 TEXT NOT NULL,
                width INTEGER NOT NULL CHECK (width=1080),
                height INTEGER NOT NULL CHECK (height=1920),
                duration_ms INTEGER NOT NULL CHECK (duration_ms>0),
                captions INTEGER NOT NULL CHECK (captions=1),
                paid_inference INTEGER NOT NULL CHECK (paid_inference=0),
                preview_sha256 TEXT NOT NULL
            )""")
            # Dispatcher.finish owns the transaction. A failing insert aborts its
            # UPDATE as well, including a duplicate receipt or invalid lease.
            db.execute("""CREATE TRIGGER IF NOT EXISTS media_finish_receipt
                AFTER UPDATE OF state ON jobs
                WHEN OLD.state='running' AND NEW.state='done'
                    AND json_type(NEW.result, '$.media_render')='object'
                BEGIN
                    SELECT CASE WHEN OLD.tag!='LOCAL' OR OLD.heavy!=1
                        OR json_extract(OLD.payload,'$.pipeline') IS NOT 'media'
                        OR json_extract(NEW.result,'$.media_render.job_id') IS NOT OLD.id
                        OR json_extract(NEW.result,'$.media_render.lease_token') IS NOT OLD.lease
                        OR json_extract(NEW.result,'$.media_render.step') IS NOT json_extract(OLD.payload,'$.step')
                        OR length(coalesce(json_extract(NEW.result,'$.media_render.id'),'')) != 32
                        OR length(coalesce(json_extract(NEW.result,'$.media_render.argv_sha256'),'')) != 64
                        OR length(coalesce(json_extract(NEW.result,'$.media_render.output_sha256'),'')) != 64
                        OR length(coalesce(json_extract(NEW.result,'$.media_render.preview_sha256'),'')) != 64
                        THEN RAISE(ABORT,'invalid media receipt binding') END;
                    INSERT INTO media_render VALUES (
                        json_extract(NEW.result,'$.media_render.id'),
                        OLD.id, OLD.lease, json_extract(OLD.payload,'$.step'),
                        json_extract(NEW.result,'$.media_render.argv_sha256'),
                        json_extract(NEW.result,'$.media_render.output_sha256'),
                        json_extract(NEW.result,'$.media_render.width'),
                        json_extract(NEW.result,'$.media_render.height'),
                        json_extract(NEW.result,'$.media_render.duration_ms'),
                        json_extract(NEW.result,'$.media_render.captions'),
                        json_extract(NEW.result,'$.media_render.paid_inference'),
                        json_extract(NEW.result,'$.media_render.preview_sha256')
                    );
                END""")

    def enqueue(self, job_id, payload, tag="LOCAL"):
        self.gateway.checkpoint()
        if tag != "LOCAL":
            raise ControlDenied("media requires local dispatch")
        validate_job(payload)
        self.rights.require(payload["rights_id"], payload["range_key"])
        self.gateway.ensure_secret_free(payload)
        result = self.dispatcher.enqueue(job_id, "LOCAL", payload, heavy=True)
        self.gateway.audit.event("allow", "media_enqueued")
        return result

    def _lease_plan(self, lease):
        self.gateway.checkpoint()
        with self.store.transaction() as db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (lease.id,)).fetchone()
            if (
                not row
                or row["state"] != "running"
                or row["lease"] != lease.token
                or row["expires"] <= self.dispatcher.clock()
                or row["tag"] != "LOCAL"
                or row["heavy"] != 1
                or parse(row["payload"]) != lease.payload
            ):
                raise ControlDenied("invalid media lease")
        if not self.dispatcher.allowed(heavy=True):
            raise ControlDenied("media thermal or telemetry pause")
        payload = lease.payload
        validate_job(payload)
        rights = self.rights.require(payload["rights_id"], payload["range_key"])
        root = self.store.path.parent
        directory = root / "media" / digest(payload["range_key"])
        # For download rights the evidence note is the exact authorized HTTPS URL.
        return payload["step"], root, directory, rights["evidence_note"]

    def plan(self, lease):
        step, root, directory, url = self._lease_plan(lease)
        self.gateway.checkpoint()
        if not self.dispatcher.allowed(heavy=True):
            raise ControlDenied("media thermal or telemetry pause")
        fake = self.fakes.get(step)
        if step == "ytdlp":
            argv = plan_ytdlp(root, directory, url, fake=fake)
        elif step == "whisper":
            argv = plan_whisper(root, directory, fake=fake)
        else:
            argv = plan_ffmpeg(root, directory, fake=fake)
        self.gateway.checkpoint()
        self.gateway.audit.event("allow", "media_plan")
        return argv

    def finish(self, lease, receipt):
        step, root, directory, url = self._lease_plan(lease)
        if step not in self.fakes:
            raise IntegrationUnavailable("media binary disabled")
        if (
            type(receipt) is not dict
            or set(receipt)
            != {
                "id",
                "job_id",
                "lease_token",
                "step",
                "argv_sha256",
                "output_sha256",
                "width",
                "height",
                "duration_ms",
                "captions",
                "paid_inference",
                "preview_sha256",
            }
            or not hex_value(receipt["id"], 32)
            or receipt["job_id"] != lease.id
            or receipt["lease_token"] != lease.token
            or receipt["step"] != step
            or receipt["argv_sha256"] != digest(arguments(step, root, directory, url))
            or not hex_value(receipt["output_sha256"], 64)
            or not hex_value(receipt["preview_sha256"], 64)
            or any(
                type(receipt[k]) is not int or receipt[k] != v
                for k, v in (
                    ("width", 1080),
                    ("height", 1920),
                    ("captions", 1),
                    ("paid_inference", 0),
                )
            )
            or type(receipt["duration_ms"]) is not int
            or receipt["duration_ms"] <= 0
        ):
            raise ControlDenied("invalid render receipt")
        self.gateway.checkpoint()
        self.dispatcher.finish(lease, {"media_render": receipt})
        self.gateway.audit.event("allow", "media_render_finished")
