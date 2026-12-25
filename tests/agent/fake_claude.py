"""A stand-in for the `claude` program. It makes no network call.

The test copies it to a directory on PATH and puts scenario.json beside it. It records
how it was run and plays back invented stream-json events.
"""

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def beside(name: str) -> str:
    return os.path.join(HERE, name)


def value_after(arguments: list, flag: str) -> str:
    return arguments[arguments.index(flag) + 1]


def read(path: str) -> str:
    with open(path, encoding="utf-8") as file:
        return file.read()


def main() -> int:
    with open(beside("scenario.json"), encoding="utf-8") as file:
        scenario = json.load(file)
    arguments = sys.argv[1:]
    with open(beside("calls.log"), "a", encoding="utf-8") as file:
        file.write(" ".join(arguments[:2]) + "\n")

    if arguments == ["--version"]:
        print(scenario.get("version", "2.1.358") + " (Claude Code)")
        return 0
    if arguments == ["auth", "status"]:
        print(json.dumps({"email": "someone@account.example", "orgName": "Invented Org"}))
        return 0 if scenario.get("signed_in", True) else 1

    record = {
        "arguments": arguments,
        "stdin": sys.stdin.read(),
        "environment": dict(os.environ),
        "cwd": os.getcwd(),
        "cwd_files": os.listdir("."),
        "system_prompt": read(value_after(arguments, "--system-prompt-file")),
        "mcp_config": json.loads(read(value_after(arguments, "--mcp-config"))),
    }
    if scenario.get("hang"):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        record["pids"] = [os.getpid(), child.pid]
    with open(beside("record.json"), "w", encoding="utf-8") as file:
        json.dump(record, file)

    for event in scenario.get("events", []):
        print(json.dumps(event), flush=True)
    if scenario.get("hang"):
        time.sleep(60)
    return scenario.get("exit_code", 0)


if __name__ == "__main__":
    sys.exit(main())
