# Log (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

So that what the program did is next to what the server recorded. The
answer is empty.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.log` |
| Request | `LogRequest` |
| Response | `LogResponse` |

<!-- /generated -->

## Basic example

Writes a message in the log of the server.

```python
client.log(log_message="backup of 2026-12-11 finished")
```

## Advanced example

Leaves a trace of a job in the log of the server, next to the operations it
did. Each message has the identifier of the run. The job does not fail if
the server cannot write the message.

```python
import logging
import uuid

from kmipkit import KmipError, ServerError
from kmipkit.constants import ResultReason

local = logging.getLogger("rotation")


class JobLog:
    def __init__(self, job: str) -> None:
        self.prefix = f"{job} {uuid.uuid4().hex[:8]}"
        self.supported = True

    def write(self, message: str) -> None:
        text = f"{self.prefix}: {message}"
        local.info(text)
        if not self.supported:
            return
        try:
            client.log(log_message=text)
        except ServerError as refused:
            if refused.result_reason == ResultReason.OPERATION_NOT_SUPPORTED:
                self.supported = False  # do not ask again
            local.warning("not in the server's log: %s", refused.message)
        except KmipError as error:
            local.warning("not in the server's log: %s", error.message)


log = JobLog("rotation")
log.write("started")
new_key = client.re_key(key).unique_identifier
log.write(f"{key} replaced by {new_key}")
```

Never put a key or a password in a message: other people read that log.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `log_message` | `str \| None` | **Required.** *Log Message*: the message. |

## The response

No fields.

## What can go wrong

- **Others read that log**: no keys, passwords or personal data in it.
- **It may be nowhere to be seen**: where the server writes it is its own matter.

## Related

[Query](query.md).

<!-- /generated -->
