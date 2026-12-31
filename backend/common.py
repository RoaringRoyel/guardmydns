import os
import time
import redis
from pydantic import BaseModel, Field

class DnsEvent(BaseModel):
    event_id: str
    ts: float
    is_response: bool
    client_ip: str
    client_port: int
    server_ip: str
    txid: int
    qname: str = Field(max_length=255)
    qtype: int
    rcode: int = 0
    answers: list[str] = []
    ttls: list[int] = []

def connect():
    return redis.Redis(host=os.getenv("REDIS_HOST", "redis"),
                       password=os.getenv("REDIS_PASSWORD"),
                       decode_responses=True)

def consume(r, stream, group, name="worker-1"):
    """Yield messages from a stream; acknowledge each one after it is handled."""
    try:
        r.xgroup_create(stream, group, id="0", mkstream=True)
    except redis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise
    last = "0"  # first replay anything unacknowledged, then read new
    while True:
        try:
            reply = r.xreadgroup(group, name, {stream: last}, count=100, block=5000)
            messages = reply[0][1] if reply else []
            if last == "0" and not messages:
                last = ">"
                continue
            for msg_id, fields in messages:
                yield fields["data"]
                r.xack(stream, group, msg_id)
        except (redis.ConnectionError, redis.TimeoutError):
            time.sleep(2)   # Redis is restarting; try again
            last = "0"
