#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
"""Runs docs/QUICKSTART.md as written, against this checkout's build.

Each fenced bash block follows a marker that says what to do with it:

    <!-- quickstart: run -->    run it; it must exit 0
    <!-- quickstart: start -->  start it in the background and wait for
                                `tunnelward dev: ready.`
    <!-- quickstart: skip (why) -->  leave it out, saying why
    <!-- quickstart: stop -->   stop what `start` started (no block)
    <!-- quickstart: repeat N --> run section N's `run` blocks again

A paragraph after a block that begins "The answer is `X`" must match
the block's output exactly. The whole page must run within the time it
promises. Usage: scripts/quickstart.py [page]
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MARKER = re.compile(r"<!-- quickstart: (run|start|skip|stop|repeat)\b ?([^>]*?) ?-->")
SECTION = re.compile(r"^## (\d+)\.")
ANSWER = re.compile(r"^The answer is `(.+)`\.$")
BUDGET_SECS = 120  # what runs here; installing is the page's first minute


def fail(message):
    sys.exit(f"quickstart: {message}")


def steps(text):
    """The page as (section, action, argument, block, answer) tuples."""
    lines, out, section, pending = text.splitlines(), [], None, []
    i = 0
    while i < len(lines):
        line = lines[i]
        if m := SECTION.match(line):
            section = m.group(1)
        elif m := MARKER.fullmatch(line.strip()):
            action, arg = m.groups()
            if action in ("stop", "repeat"):
                out.append((section, action, arg, None, None))
            else:
                pending.append((action, arg))
        elif line.strip() == "```bash":
            end = lines.index("```", i + 1)
            block = "\n".join(lines[i + 1 : end])
            if not pending:
                fail(f"section {section}: a bash block with no quickstart marker")
            action, arg = pending.pop(0)
            following = next((l for l in lines[end + 1 :] if l.strip()), "")
            answer = ANSWER.match(following)
            out.append((section, action, arg, block, answer and answer.group(1)))
            i = end
        i += 1
    if pending:
        fail(f"a marker with no block after it: {pending}")
    return out


def run(block, cwd, env, answer):
    done = subprocess.run(["bash", "-euo", "pipefail", "-c", block], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=30)
    if done.returncode != 0:
        fail(f"exit {done.returncode}:\n{block}\n{done.stdout}{done.stderr}")
    if answer is not None and done.stdout.strip() != answer:
        fail(f"the page promises\n  {answer}\nbut got\n  {done.stdout.strip()}")
    print(f"  ok    {block.splitlines()[0]}")


def start(block, cwd, env):
    proc = subprocess.Popen(["bash", "-c", "exec " + block], cwd=cwd, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = proc.stdout.readline()
    if not line.startswith("tunnelward dev: ready."):
        proc.kill()
        fail(f"'{block}' did not get ready: {line}{proc.stderr.read()}")
    print(f"  ok    {block} (ready)")
    return proc


def stop(proc):
    if proc is not None:
        proc.terminate()
        proc.wait(timeout=10)


def main():
    page = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "docs/QUICKSTART.md")
    subprocess.run(["cargo", "build", "-q", "--locked", "-p", "tunnelward"], cwd=ROOT, check=True)
    env = dict(os.environ, PATH=os.path.join(ROOT, "target/debug") + os.pathsep + os.environ["PATH"])
    work = tempfile.mkdtemp(prefix="tw-quickstart-")
    shutil.copy(os.path.join(ROOT, "examples/hello-mcp/server.py"), work)
    plan, running, began = steps(open(page, encoding="utf-8").read()), None, time.monotonic()
    try:
        for section, action, arg, block, answer in plan:
            if action == "skip":
                print(f"  skip  {block.splitlines()[0]} {arg}")
            elif action == "run":
                run(block, work, env, answer)
            elif action == "start":
                stop(running)
                running = start(block, work, env)
            elif action == "stop":
                stop(running)
                running = None
            elif action == "repeat":
                again = [p for p in plan if p[0] == arg and p[1] == "run"]
                if not again:
                    fail(f"repeat {arg}: section {arg} has nothing to run")
                for _, _, _, b, a in again:
                    run(b, work, env, a)
    finally:
        stop(running)
        shutil.rmtree(work, ignore_errors=True)
    took = time.monotonic() - began
    if took > BUDGET_SECS:
        fail(f"took {took:.0f} s, over the {BUDGET_SECS} s budget")
    print(f"quickstart: OK, {took:.1f} s")


if __name__ == "__main__":
    main()
