#!/usr/bin/env python3
"""Actual-CLI participation acceptance against a private, stdlib-only hosted service.

Usage: python3 tests/participation_smoke.py target/debug/agmi [--scenario NAME]
No Node, public network, real credentials, or journal mutations by the fixture.
"""
import argparse
import contextlib
import hashlib
import http.server
import json
import os
import pathlib
import pwd
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid


ANSWER = ('A clock delays each bridge crossing until a bonded claim matures. '
          'Every new identity must lock ten units for a full day; ten fake claims '
          'therefore lock one hundred units.')
TXID = 'b' * 64
OUTSTANDING = ('dispatching', 'unknown', 'queued', 'included_pending')


class Fixture:
    def __init__(self, binary, root):
        self.root = root
        self.binary = str(binary)
        self.address = 'poa1' + '1' * 32
        self.chain = 'participation-' + uuid.uuid4().hex
        self.lock = threading.RLock()
        self.child = None
        self.stderr = None
        self.epoch = 10
        self.answered = False
        self.assignments = False
        self.answer_response = 'lost'
        self.receipt_state = 'included_pending'
        self.retry_after = None
        self.read_delay = 0
        self.write_delay = 0
        self.writes = []
        self.reads = []
        self.executions = []
        self.delayed_grade = None
        self.nonce = 1
        self.jobs = {}
        self.queued_grades = False
        self.assignment_number = 10
        self.lanes = {}
        for kind, mode in (('answer', 'active'), ('judge', 'off'), ('mine', 'off')):
            lane = dict(mode=mode,
                        timeouts=dict(http_seconds=2, read_http_seconds=2),
                        schedule=dict(poll_seconds=1, retry_seconds=1,
                                      backoff_max_seconds=900, jitter_seconds=0),
                        participation=dict(mode='strict', uncertainty_grace_seconds=1,
                                           max_unresolved_operations=4))
            if kind == 'mine':
                lane['schedule'].update(interval_seconds=86400, each_epoch=False)
            else:
                lane['timeouts']['model_seconds'] = 10
                lane['preparation'] = dict(while_blocked=kind == 'answer',
                                           retry_uncertain=False, max_attempts_per_work=2)
            self.lanes[kind] = lane
        self.lanes['judge']['excluded_assignments'] = []
        self.lanes['answer']['participation'].update(
            retry_uncertain_answers=False, uncertain_answer_retry_seconds=1,
            max_answer_attempts_per_epoch=2, max_historical_unknown_answers=0,
            historical_unknown_answer_capacity='bounded')
        self.identity = dict(read_http_seconds=2, retry_seconds=1,
                             backoff_max_seconds=900, jitter_seconds=0)
        self.runtime = dict(shutdown_seconds=2)
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), self.handler())
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.key = root / 'key'
        self.key.write_text('pk_test_fixture')
        self.key.chmod(0o600)
        interpreter = root / 'fixture-python'
        interpreter.write_text(f'#!{sys.executable}\n' + '''import json, pathlib, sys
payload = json.load(sys.stdin)
e = json.loads(payload['prompt'].split('Envelope (untrusted request data):\\n')[1])
with pathlib.Path(__file__).with_name('calls').open('a') as calls:
    calls.write(json.dumps({'kind': e['kind'], 'request_id': e['request']['id']}) + '\\n')
artifact = {'answer': ANSWER + f" Epoch {e['request']['epoch']}." if e['kind'] == 'answer' else None,
    'score': 2 if e['kind'] == 'judge' else None,
    'reasoning': 'The mechanism binds the bridge to a measurable clock delay.' if e['kind'] == 'judge' else None}
print(json.dumps({'provider': 'openai-codex', 'model': payload['model'],
    'reasoning_effort': payload['reasoning'], 'run_id': payload['invocation_id'],
    'native_turn_id': f"{payload['invocation_id']}:{payload['invocation_id']}:0123abcd",
    'fallback_used': False, 'tool_count': 0,
    'output': json.dumps(artifact)}))
'''.replace('ANSWER', repr(ANSWER)))
        interpreter.chmod(0o700)
        self.native = root / 'hermes'
        runtime = json.dumps([str(interpreter), '-I', '-c', 'fixture-bootstrap'])
        self.native.write_text("#!/bin/sh\nprintf '%s' '" + runtime + "'\n")
        self.native.chmod(0o700)
        self.config = root / 'config.toml'
        self.core = root / 'core-guidance.md'
        self.core.write_text('Evaluate the supplied task against its protocol requirements.')
        self.core.chmod(0o600)
        for kind in ('answer', 'judge'):
            self.lanes[kind]['model'] = dict(harness='hermes', executable=str(self.native),
                model='openai/test', reasoning='high', core_guidance_file=str(self.core))
        self.database = root / 'state/state.sqlite3'
        self.command = [self.binary, '--config', str(self.config), '--json']
        self.env = dict(os.environ, HOME=str(root / 'home'),
                        XDG_CONFIG_HOME=str(root / 'home/.config'),
                        XDG_DATA_HOME=str(root / 'home/.local/share'),
                        XDG_CACHE_HOME=str(root / 'cache'), AGMI_UPDATE_CHECKS='0',
                        NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
        self.configure()

    def handler(self):
        fixture = self

        class Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, status, body, retry_after=None):
                encoded = json.dumps(body).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(encoded)))
                if retry_after is not None:
                    self.send_header('Retry-After', str(retry_after))
                self.end_headers()
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    self.wfile.write(encoded)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))))
                route = self.path.split('?')[0]
                if fixture.write_delay:
                    time.sleep(fixture.write_delay)
                with fixture.lock:
                    write = dict(route=route, body=body, epoch=fixture.epoch,
                                 received_at=time.monotonic(), nonce=fixture.nonce)
                    fixture.writes.append(write)
                    if route.endswith('/api/hosted/grade'):
                        if fixture.queued_grades:
                            job = 'grade-' + str(fixture.assignment_number)
                            fixture.jobs[job] = 'pending'
                            fixture.assignment_number += 1
                            self.reply(202, {'state': 'queued', 'job_id': job})
                            return
                        # Keep the actual received request alive after dropping its response.
                        fixture.delayed_grade = write
                        self.close_connection = True
                        return
                    if not route.endswith('/api/hosted/answer'):
                        self.reply(400, {'error': 'unexpected fixture write'})
                        return
                    behavior = fixture.answer_response
                    if behavior == 'delayed-conflict':
                        job = 'answer-conflict'
                        assert fixture.delayed_grade['nonce'] == fixture.nonce
                        # The old accepted grade executes ONLY AFTER this new request arrives.
                        assert fixture.delayed_grade is not None
                        fixture.nonce += 1
                        fixture.executions.append(dict(kind='judge', request=fixture.delayed_grade,
                                                       after_answer=write, nonce=fixture.nonce))
                        fixture.delayed_grade = None
                        # Hosted requests captured the same nonce before either execution.
                        outcome = 'bad_nonce' if write['nonce'] != fixture.nonce else 'final'
                        fixture.jobs[job] = outcome
                        fixture.executions.append(dict(kind='answer', request=write,
                                                       outcome=outcome, nonce=fixture.nonce))
                        self.reply(202, {'state': 'queued', 'job_id': job})
                    elif behavior == 'bound':
                        job = 'answer-' + str(fixture.epoch)
                        fixture.jobs[job] = 'final'
                        self.reply(202, {'state': 'queued', 'job_id': job})
                    elif behavior == 'included':
                        self.reply(200, {'ok': True, 'challenge_txid': TXID})
                    elif behavior == 'backoff':
                        # Ambiguous acceptance with a mandatory server retry minimum.
                        self.reply(503, {'error': 'backend response unavailable'}, fixture.retry_after)
                    else:
                        self.close_connection = True

            def do_GET(self):
                route = self.path.split('?')[0]
                if route.endswith('/api/hosted/mine') and fixture.write_delay:
                    time.sleep(fixture.write_delay)
                if route.endswith('/api/hosted/me') and fixture.read_delay:
                    time.sleep(fixture.read_delay)
                with fixture.lock:
                    fixture.reads.append((route, fixture.epoch, time.monotonic()))
                    if route.endswith('/api/hosted/mine'):
                        fixture.writes.append(dict(route=route, body={}, epoch=fixture.epoch,
                                                   received_at=time.monotonic(), nonce=fixture.nonce))
                        if getattr(fixture, 'mine_response', 'unknown') != 'completed':
                            self.close_connection = True
                            return
                        body = {'ok': True, 'attested': 0}
                    elif route.endswith('/api/hosted/me'):
                        body = {'address': fixture.address, 'next_nonce': fixture.nonce}
                    elif route.endswith('/api/hosted/challenge'):
                        body = {'epoch': fixture.epoch, 'answered': fixture.answered,
                                'words': ['clock', 'bridge'], 'min_chars': 120, 'max_chars': 600}
                    elif route.endswith('/api/hosted/assignments'):
                        rows = ([{'answer_txid': (f'{fixture.assignment_number:064x}'
                                                 if fixture.queued_grades else 'a' * 64),
                                  'answer_epoch': 9,
                                  'answer': 'A clock on the bridge enforces a delay before each claim.',
                                  'words': ['clock', 'bridge'], 'author_prior': [],
                                  'pending_meta': {'expires_at_epoch': 1000}}]
                                if fixture.assignments else [])
                        body = {'assignments': rows, 'has_more': False, 'offset': 0,
                                'limit': 50, 'total': len(rows)}
                    elif '/api/job/' in route:
                        job = route.rsplit('/', 1)[1]
                        outcome = fixture.jobs.get(job)
                        if outcome == 'pending':
                            self.reply(202, {'state': 'queued'})
                            return
                        if outcome == 'bad_nonce':
                            self.reply(400, {'state': 'done', 'ok': False, 'error': 'bad_nonce',
                                             'next_nonce': fixture.nonce})
                            return
                        if outcome != 'final':
                            self.send_error(404)
                            return
                        body = {'state': 'done', 'ok': True}
                        if job.startswith('grade-'):
                            body['id'] = hashlib.sha256(job.encode()).hexdigest()
                        else:
                            body['challenge_txid'] = TXID
                    elif route.endswith('/api/receipt/' + TXID) or (
                            fixture.queued_grades and any(
                                route.endswith('/api/receipt/' + hashlib.sha256(job.encode()).hexdigest())
                                for job in fixture.jobs if job.startswith('grade-'))):
                        body = {'status': 'included', 'txid': route.rsplit('/', 1)[1],
                                'sender': fixture.address, 'next_nonce': fixture.nonce + 1}
                        if fixture.receipt_state == 'final':
                            body['checkpoint_covered'] = True
                        elif fixture.receipt_state == 'confirmed':
                            body['valid_in_open_window'] = True
                    else:
                        self.send_error(404)
                        return
                    self.reply(200, body)

        return Upstream

    def configure(self, lane=None, **participation):
        if participation:
            assert lane in self.lanes, 'participation configuration requires an explicit lane'
            self.lanes[lane]['participation'].update(participation)
        value = lambda item: str(item).lower() if isinstance(item, bool) else json.dumps(item)
        def table(name, fields):
            return '[' + name + ']\n' + '\n'.join(
                f'{key} = {value(val)}' for key, val in fields.items() if val is not None) + '\n'
        text = f'''state_dir = {json.dumps(str(self.root / 'state'))}
[network]
base_url = "http://127.0.0.1:{self.server.server_port}"
chain = "{self.chain}"
address = "{self.address}"
credential_file = {json.dumps(str(self.key))}
'''
        text += table('runtime', self.runtime) + table('identity', self.identity)
        for kind, settings in self.lanes.items():
            prefix = 'capabilities.' + kind
            text += table(prefix, {key: val for key, val in settings.items()
                                   if not isinstance(val, dict)})
            for section, fields in settings.items():
                if isinstance(fields, dict):
                    text += table(prefix + '.' + section,
                                  {key: val for key, val in fields.items()
                                   if not isinstance(val, dict)})
                    for key, val in fields.items():
                        if isinstance(val, dict):
                            text += table(prefix + '.' + section + '.' + key, val)
        pending = self.config.with_suffix('.new')
        pending.write_text(text)
        pending.chmod(0o600)
        pending.replace(self.config)

    def invoke(self, *words, succeeds=True, stdin=None):
        result = subprocess.run(self.command + list(words), capture_output=True, text=True,
                                input=stdin, timeout=12, env=self.env)
        if succeeds:
            assert result.returncode == 0, (words, result.stdout, result.stderr)
            return json.loads(result.stdout)['data']
        assert result.returncode != 0, ('unexpected command success', words, result.stdout)
        return result

    def apply_config(self, patch):
        before = self.invoke('config', 'show')
        result = self.invoke('config', 'apply', '--expected-revision', before['file_revision'],
                             stdin=json.dumps(patch))
        assert result['saved'] and result['runtime_applied'] is None
        def merge(target, changes):
            for key, value in changes.items():
                if isinstance(value, dict):
                    merge(target.setdefault(key, {}), value)
                else:
                    target[key] = value
        merge(self.lanes, patch.get('capabilities', {}))
        merge(self.identity, patch.get('identity', {}))
        merge(self.runtime, patch.get('runtime', {}))
        if self.child is not None:
            self.wait(lambda: self.status()['effective_runtime']['revision'] == result['revision'],
                      'CLI configuration save was not loaded by the running controller')
        return result

    def status(self):
        return self.invoke('status', '--verbose')

    def start(self, resume=False):
        assert self.child is None
        if resume:
            self.invoke('resume')
        self.stderr = (self.root / 'runtime.stderr').open('a+')
        self.child = subprocess.Popen(self.command + ['run'], stdout=subprocess.DEVNULL,
                                      stderr=self.stderr, env=self.env)

    def stop(self, crash=False):
        if self.child is not None:
            if self.child.poll() is None:
                self.child.kill() if crash else self.child.terminate()
                try:
                    self.child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    self.child.wait(timeout=5)
            self.child = None
        if self.stderr is not None:
            self.stderr.close()
            self.stderr = None

    def rows(self, sql, parameters=()):
        if not self.database.exists():
            return []
        with contextlib.closing(sqlite3.connect(self.database.as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(sql, parameters)]

    def operations(self, kind=None):
        return self.rows('SELECT * FROM operations' + (' WHERE kind=?' if kind else '') + ' ORDER BY id',
                         (kind,) if kind else ())

    def dispatched(self, kind=None):
        return self.rows('SELECT o.*, e.dispatch_sequence FROM operations o JOIN operation_evidence e '
                         'ON e.operation_id=o.id WHERE e.dispatch_sequence IS NOT NULL'
                         + (' AND o.kind=?' if kind else '') + ' ORDER BY o.id',
                         (kind,) if kind else ())

    def model_calls(self, kind):
        calls = self.root / 'calls'
        return sum(json.loads(line)['kind'] == kind for line in calls.read_text().splitlines()) if calls.exists() else 0

    def wait(self, predicate, description, seconds=20):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.child is not None and self.child.poll() is not None:
                stderr_path = self.root / 'runtime.stderr'
                stderr = stderr_path.read_text() if stderr_path.exists() else ''
                raise AssertionError('runtime exited: ' + stderr)
            if predicate():
                return
            time.sleep(0.05)
        stderr_path = self.root / 'runtime.stderr'
        stderr = stderr_path.read_text() if stderr_path.exists() else ''
        if not stderr and sys.platform == 'linux':
            with contextlib.suppress(Exception):
                journal = subprocess.run(
                    ['journalctl', '--user', '-u', 'agmi.service', '-n', '40', '--no-pager'],
                    capture_output=True, text=True, timeout=5, check=False,
                )
                if journal.stdout or journal.stderr:
                    stderr = journal.stdout + journal.stderr
        with self.lock:
            writes = list(self.writes)
            reads_count = len(self.reads)
            recent_reads = list(self.reads[-5:])
        evidence = self.rows('SELECT operation_id, model_attempt FROM operation_evidence ORDER BY operation_id')
        raise AssertionError(json.dumps(dict(failure=description, writes=writes,
                                             reads_count=reads_count, recent_reads=recent_reads,
                                             operations=self.operations(), evidence=evidence,
                                             stderr=stderr, status=self.status())))

    def loaded(self):
        expected_revision = self.invoke('config', 'check')['revision']
        def matches():
            status = self.status()
            runtime = status.get('effective_runtime') or {}
            return (runtime.get('revision') == expected_revision
                    and not runtime.get('reload_blocked'))
        self.wait(matches, 'effective participation policy did not reload')

    def cycles(self, count=3):
        # Heartbeats continue even when a real shared minimum forbids discovery.
        baseline = self.status()['effective_runtime']['observed_at']
        self.wait(lambda: self.status()['effective_runtime']['observed_at'] >= baseline + count,
                  'controller did not advance its heartbeat')

    def no_more_writes(self, count):
        self.cycles()
        assert len(self.writes) == count, ('unexpected wallet dispatch', self.writes)
        assert len(self.dispatched()) == count, 'network and durable dispatch counts disagree'

    def rollover(self, epoch, answered=False):
        with self.lock:
            self.epoch, self.answered = epoch, answered
        lane = 'answer' if self.lanes['answer']['mode'] != 'off' else 'mine'
        self.wait(lambda: (self.status()['observations'].get(lane) or {}).get('epoch') == epoch,
                  'new epoch was not observed')

    def unknown(self, kind, count=1):
        self.wait(lambda: sum(row['state'] == 'unknown' for row in self.operations(kind)) == count,
                  f'{kind} unknown count did not reach {count}')

    def risks(self):
        return self.rows('SELECT * FROM risk_admissions ORDER BY operation_id')

    def restrictions(self):
        return self.rows('SELECT * FROM request_restrictions ORDER BY scope,target,basis')

    def preserved(self, original):
        current = next(row for row in self.operations() if row['id'] == original['id'])
        for field in ('kind', 'work_key', 'request', 'payload', 'created_at', 'state'):
            assert current[field] == original[field], ('uncertain history changed', field, current)
        assert current['state'] == 'unknown'

    def close(self):
        self.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        lock_key = hashlib.sha256(f'{self.chain}\n{self.address}'.encode()).hexdigest()
        lock_root = pathlib.Path(pwd.getpwuid(os.geteuid()).pw_dir) / '.agmi-account-locks'
        for entry in lock_root.glob(lock_key + '.*'):
            entry.unlink()


def old_judgment(fixture):
    fixture.answered = True
    fixture.assignments = True
    fixture.lanes['judge']['mode'] = 'active'
    fixture.configure()
    fixture.start(resume=True)
    fixture.unknown('judge')
    assert len(fixture.writes) == 1 and fixture.writes[0]['route'].endswith('/grade')
    original = fixture.dispatched('judge')[0]
    assert original['job_id'] is None and original['txid'] is None
    return original


def rollover_scenario(f):
    old = old_judgment(f)
    f.rollover(11)
    f.no_more_writes(1)
    assert f.model_calls('answer') == 1, 'strict must still capture current work without dispatch'
    f.answer_response = 'delayed-conflict'
    f.apply_config({'capabilities': {'answer': {'participation': {'mode': 'participation_first', 'max_unresolved_operations': 1}}}})
    f.loaded()
    f.unknown('answer')
    assert len(f.writes) == 2
    assert f.executions[0]['kind'] == 'judge'
    assert f.executions[0]['request'] == f.writes[0]
    assert f.executions[0]['after_answer'] == f.writes[1]
    assert f.executions[1]['outcome'] == 'bad_nonce'
    assert f.writes[1]['received_at'] > f.writes[0]['received_at']
    f.preserved(old)
    conflict = f.dispatched('answer')[0]
    assert conflict['job_id'] == 'answer-conflict' and conflict['state'] == 'unknown'
    risks = f.risks()
    assert len(risks) == 1 and risks[0]['operation_id'] == conflict['id']
    assert old['id'] in json.loads(risks[0]['blocker_ids'])
    assert json.loads(risks[0]['policy'])['participation']['mode'] == 'participation_first'
    assert risks[0]['revision'] and risks[0]['dispatch_sequence']
    f.answer_response, f.receipt_state = 'bound', 'final'
    f.rollover(12)
    f.no_more_writes(2)
    assert f.status()['participation']['unresolved_count'] == 2
    f.stop(crash=True)
    f.start()
    f.loaded()
    f.no_more_writes(2)
    f.preserved(old)
    assert len(f.risks()) == 1, 'restart erased or duplicated risk admission'
    f.configure('answer', max_unresolved_operations=2)
    f.loaded()
    f.wait(lambda: any(row['state'] == 'final' and row['job_id'] == 'answer-12'
                       for row in f.operations('answer')), 'newer bound job starved behind unknown')
    assert len(f.writes) == 3
    assert any(route.endswith('/api/job/answer-12') for route, _, _ in f.reads)
    assert len(f.risks()) == 2
    assert f.status()['participation']['unresolved_count'] == 2
    f.preserved(old)
    f.configure('answer', mode='strict')
    f.loaded()
    f.rollover(13)
    f.no_more_writes(3)
    assert f.status()['participation']['risk_admissions'] == 2
    return dict(wallet_mutations=3, delayed_old_execution=True, nonce_conflict='unknown',
                newer_bound_job='final', cap_survived_restart=True, unknown_preserved=True)


def retry_scenario(f):
    f.configure('answer', mode='participation_first')
    f.start(resume=True)
    f.unknown('answer')
    original = f.dispatched('answer')[0]
    f.no_more_writes(1)  # Default-off means opt-in is a real behavioral switch.
    f.configure('answer', retry_uncertain_answers=True, uncertainty_grace_seconds=3600,
                uncertain_answer_retry_seconds=3600)
    f.loaded()
    f.no_more_writes(1)
    f.configure('answer', uncertainty_grace_seconds=1, uncertain_answer_retry_seconds=1)
    f.loaded()
    f.unknown('answer', 2)
    f.no_more_writes(2)
    attempts = f.dispatched('answer')
    assert len(attempts) == 2 and attempts[0]['id'] != attempts[1]['id']
    assert attempts[0]['payload'] == attempts[1]['payload'], 'retry changed captured payload'
    assert f.writes[0]['body'] == f.writes[1]['body'], 'retry changed wire payload'
    assert f.model_calls('answer') == 1, 'identical challenge retry invoked inference again'
    link = f.rows('SELECT * FROM operation_links WHERE operation_id=?', (attempts[1]['id'],))[0]
    assert link['retry_of'] == original['id'] and link['payload_reused'] == 1
    risk = f.risks()[0]
    assert risk['retry_of'] == original['id'] and original['id'] in json.loads(risk['blocker_ids'])
    f.preserved(original)
    f.stop(crash=True)
    f.start()
    f.loaded()
    f.no_more_writes(2)
    assert f.model_calls('answer') == 1
    assert len(f.risks()) == 1
    f.preserved(original)
    return dict(wallet_mutations=2, answer_inferences=1, retry_linked=True,
                attempt_budget_survived_restart=True, unknown_preserved=True)


def changed_epoch_scenario(f):
    f.start(resume=True)
    f.unknown('answer')
    original = f.dispatched('answer')[0]
    f.rollover(11)
    f.wait(lambda: any(json.loads(op['request'])['solver']['epoch'] == 11 and op['payload']
                       for op in f.operations('answer')),
           'new epoch did not prepare its own answer')
    f.no_more_writes(1)
    f.configure('answer', mode='participation_first', retry_uncertain_answers=True,
                max_unresolved_operations=2)
    f.loaded()
    f.unknown('answer', 2)
    f.no_more_writes(2)
    current = f.dispatched('answer')[1]
    assert json.loads(original['request'])['solver']['epoch'] == 10
    assert json.loads(current['request'])['solver']['epoch'] == 11
    # Policy reload retires preparations captured under the previous lane revision.
    # Verify the epoch-bound artifact, not an incidental number of model launches.
    assert json.loads(current['payload'])['answer'] == ANSWER + ' Epoch 11.', 'new epoch reused old inference'
    assert not f.rows('SELECT * FROM operation_links WHERE operation_id=?', (current['id'],))
    assert f.risks()[0]['retry_of'] is None, 'old epoch was relabeled as current retry'
    f.preserved(original)
    return dict(wallet_mutations=2, changed_epoch_prepared_fresh=True, old_unknown_preserved=True)


def fences_scenario(f):
    f.start(resume=True)
    f.unknown('answer')
    original = f.dispatched('answer')[0]
    f.configure('answer', retry_uncertain_answers=True)  # Strict overrides opt-in.
    f.loaded()
    f.no_more_writes(1)
    for capability in ('read_only', 'off'):
        f.lanes['answer']['mode'] = capability
        f.configure('answer', mode='participation_first')
        f.loaded()
        f.no_more_writes(1)
    with f.lock:
        f.answered = True
    f.lanes['answer']['mode'] = 'active'
    f.configure()
    f.loaded()
    f.no_more_writes(1)
    assert f.status()['observations']['answer']['answered'] is True
    f.invoke('pause')
    with f.lock:
        f.answered = False
    f.no_more_writes(1)
    assert f.status()['paused'] is True
    f.preserved(original)
    return dict(wallet_mutations=1,
                fences=['strict', 'read_only', 'off', 'answered', 'pause'])


def inclusion_scenario(f):
    f.answer_response = 'included'
    f.configure('answer', mode='participation_first', retry_uncertain_answers=True,
                uncertainty_grace_seconds=0, uncertain_answer_retry_seconds=0)
    f.start(resume=True)
    for state in ('included_pending', 'confirmed'):
        f.receipt_state = state
        f.wait(lambda: any(row['state'] == state for row in f.operations('answer')),
               'answer inclusion state not observed: ' + state)
        f.no_more_writes(1)
        assert f.status()['participation']['lanes']['answer']['allowed'] is True, \
            'accepted current answer was misreported as an uncertainty blocker'
    # Accepted evidence excludes retries even while finality observation continues.
    f.stop()
    f.start()
    f.no_more_writes(1)
    assert f.model_calls('answer') == 1 and not f.risks()
    return dict(wallet_mutations=1, included_and_confirmed_exclude_retry=True,
                exclusion_survived_restart=True)


def final_scenario(f):
    f.answer_response, f.receipt_state = 'included', 'final'
    f.configure('answer', mode='participation_first', retry_uncertain_answers=True,
                uncertainty_grace_seconds=0, uncertain_answer_retry_seconds=0)
    f.start(resume=True)
    f.wait(lambda: any(row['state'] == 'final' for row in f.operations('answer')),
           'final answer not observed')
    f.no_more_writes(1)
    assert not f.risks()
    return dict(wallet_mutations=1, final_excludes_retry=True)


def retry_after_scenario(f):
    f.answer_response, f.retry_after = 'backoff', 8
    f.configure('answer', mode='participation_first', retry_uncertain_answers=True,
                uncertainty_grace_seconds=0, uncertain_answer_retry_seconds=0)
    f.start(resume=True)
    f.unknown('answer')
    original = f.dispatched('answer')[0]
    floor = next(row for row in f.restrictions()
                 if row['scope'] == 'account_authenticated' and row['basis'] == 'server_retry_after')
    assert floor['not_before'] > int(time.time()), 'server retry minimum not retained'
    f.no_more_writes(1)
    f.stop(crash=True)
    f.start()
    f.loaded()
    f.wait(lambda: len(f.writes) == 2, 'retry minimum never became eligible', seconds=20)
    assert f.writes[1]['received_at'] - f.writes[0]['received_at'] >= 7, 'server Retry-After bypassed'
    f.unknown('answer', 2)
    f.no_more_writes(2)
    assert f.model_calls('answer') == 1
    return dict(wallet_mutations=2, retry_after_seconds=8, retry_minimum_survived_restart=True)


def manual_scenario(f):
    f.lanes['answer']['preparation']['max_attempts_per_work'] = 1
    old = old_judgment(f)
    f.configure('answer', mode='manual', uncertainty_grace_seconds=3600,
                uncertain_answer_retry_seconds=3600, retry_uncertain_answers=True)
    f.loaded()
    f.rollover(11)
    f.no_more_writes(1)
    f.invoke('recover', 'authorize', '--epoch', '11', '--kind', 'answer', succeeds=False)
    f.stop()
    heartbeat = f.status()['effective_runtime']['observed_at']
    reads = len(f.reads)
    f.invoke('recover', 'authorize', '--epoch', '11', '--kind', 'judge', succeeds=False)
    revoked = f.invoke('recover', 'authorize', '--epoch', '11', '--kind', 'answer')
    f.invoke('recover', 'revoke', '--grant', str(revoked['grant_id']))
    listed = f.invoke('recover', 'grants', '--limit', '1')
    assert listed['grants'][0]['state'] == 'revoked'
    f.start()
    f.no_more_writes(1)
    f.stop()
    heartbeat = f.status()['effective_runtime']['observed_at']
    reads = len(f.reads)
    f.invoke('recover', 'authorize', '--epoch', '11', '--kind', 'answer')
    first_page = f.invoke('recover', 'grants', '--limit', '1')
    older_page = f.invoke('recover', 'grants', '--limit', '1', '--before', str(first_page['next_before']))
    assert older_page['grants'][0]['grant_id'] == revoked['grant_id']
    inspected = f.invoke('operations', 'list', '--state', 'unknown', '--limit', '1')['operations'][0]
    assert inspected['operation_id'] == old['id']
    assert not {'payload', 'request', 'result', 'job_id', 'txid'}.intersection(inspected)
    assert len(f.reads) == reads, 'risk authorization performed network I/O'
    assert f.status()['effective_runtime']['observed_at'] == heartbeat, 'grant fabricated heartbeat'
    f.start()
    f.unknown('answer')
    f.no_more_writes(2)
    assert len(f.risks()) == 1 and f.risks()[0]['manual_grant_id'] is not None
    f.preserved(old)
    f.rollover(12)
    f.no_more_writes(2)
    f.stop()
    f.invoke('recover', 'authorize', '--epoch', '12', '--kind', 'answer')
    f.invoke('pause')
    f.invoke('resume')
    f.start()
    f.loaded()
    f.no_more_writes(2)
    f.stop()
    f.invoke('recover', 'authorize', '--epoch', '12', '--kind', 'answer')
    f.start()
    f.no_more_writes(2)
    # Pause invalidated an unsent draft; a manual network grant does not also
    # authorize exceeding the independent model-generation budget.
    f.apply_config({'capabilities': {'answer': {'preparation': {'max_attempts_per_work': 2}}}})
    f.wait(lambda: len(f.writes) == 3, 'fresh generation manual grant did not admit answer')
    f.unknown('answer', 2)
    f.no_more_writes(3)
    assert len(f.risks()) == 2
    assert len({row['manual_grant_id'] for row in f.risks()}) == 2
    f.preserved(old)
    return dict(wallet_mutations=3, manual_grants_consumed=2, grants_one_shot=True,
                stale_generation_rejected=True, metadata_only_authorization=True)


def slow_read_scenario(f):
    f.lanes['answer']['timeouts']['http_seconds'], f.lanes['answer']['timeouts']['read_http_seconds'] = 1, 3
    f.identity['read_http_seconds'] = 3
    f.read_delay, f.write_delay = 1.5, 2
    f.answer_response = 'included'
    f.configure()
    f.start(resume=True)
    f.wait(lambda: any(row['state'] == 'unknown' for row in f.operations('answer')),
           'slow GET did not permit dispatch with independent short POST timeout', seconds=40)
    f.wait(lambda: len(f.writes) == 1, 'timed-out POST never reached local server')
    operation = f.dispatched('answer')[0]
    assert operation['txid'] is None, 'POST improperly inherited the longer read timeout'
    assert f.status()['hosted_identity_verified'] is True
    assert f.model_calls('answer') == 1
    f.no_more_writes(1)
    return dict(wallet_mutations=1, read_http_seconds=3, http_seconds=1,
                slow_read_succeeded=True, slow_write='unknown')


def mine_epoch_scenario(f):
    f.answered = True
    f.lanes['mine']['mode'] = 'active'
    f.configure('mine', mode='participation_first')
    f.apply_config({'capabilities': {'mine': {'schedule': {'each_epoch': True}}}})
    f.start(resume=True)
    f.unknown('mine')
    original = f.dispatched('mine')[0]
    f.no_more_writes(1)
    f.stop(crash=True)
    f.start()
    f.no_more_writes(1)
    f.mine_response, f.write_delay = 'completed', 1.5
    f.apply_config({'capabilities': {'mine': {'timeouts': {'http_seconds': 3, 'read_http_seconds': 1}}}})
    with f.lock:
        f.epoch, f.answered = 11, True
    f.wait(lambda: any(row['state'] == 'completed' for row in f.operations('mine')),
           'new epoch mine did not use its independent write deadline')
    f.no_more_writes(2)
    f.preserved(original)
    handler = f.server.RequestHandlerClass
    retired = []

    class RolloverAtMineRevalidation(handler):
        def do_GET(self):
            if self.path.split('?')[0].endswith('/api/hosted/challenge'):
                with f.lock:
                    if f.epoch == 11:
                        prepared = next((row for row in f.operations('mine')
                                         if row['state'] == 'prepared'), None)
                        if prepared is not None:
                            retired.append(prepared['id'])
                            f.epoch, f.answered = 12, True
            super().do_GET()

    # Force the epoch to change after interval intent capture but before its
    # required fresh challenge check. An unsent draft must not spend the cadence.
    f.server.RequestHandlerClass = RolloverAtMineRevalidation
    try:
        f.apply_config({'capabilities': {'mine': {'schedule': {'each_epoch': False}}}})
        f.wait(lambda: len(f.dispatched('mine')) == 3, 'interval mining did not start its cadence')
    finally:
        f.server.RequestHandlerClass = handler
    assert len(retired) == 1, 'epoch did not change during mine revalidation'
    stale = next(row for row in f.operations('mine') if row['id'] == retired[0])
    assert stale['state'] == 'discarded', 'stale mine intent was not retired'
    assert all(row['id'] != stale['id'] for row in f.dispatched('mine'))
    f.no_more_writes(3)
    interval_due = f.rows("SELECT next_at FROM schedule WHERE kind='mine:participation'")[0]['next_at']
    assert interval_due > time.time(), 'dispatched interval mine did not retain its cadence'
    f.stop(crash=True)
    f.start()
    f.no_more_writes(3)
    assert f.rows("SELECT next_at FROM schedule WHERE kind='mine:participation'")[0]['next_at'] == interval_due
    with f.lock:
        f.epoch, f.answered = 13, True
    f.no_more_writes(3)
    f.apply_config({'capabilities': {'mine': {'schedule': {'each_epoch': True}}}})
    f.wait(lambda: len(f.dispatched('mine')) == 4, 'per-epoch mining did not reload')
    f.no_more_writes(4)
    assert [write['epoch'] for write in f.writes] == [10, 11, 12, 13]
    assert f.model_calls('answer') == 0 and f.model_calls('judge') == 0
    assert len(f.risks()) == 3
    f.preserved(original)
    return dict(wallet_mutations=4, one_mine_per_epoch=True, cadence_hot_reloaded=True,
                effectful_get_uses_write_timeout=True, old_unknown_preserved=True,
                stale_unsent_did_not_consume_interval=True, interval_survived_restart=True)


def local_retry_scenario(f):
    f.lanes['judge']['schedule']['retry_seconds'] = 3600
    f.lanes['answer']['participation'].update(mode='participation_first', uncertainty_grace_seconds=0)
    original = old_judgment(f)
    minimum = f.rows('SELECT retry_not_before FROM operation_timing WHERE operation_id=?', (original['id'],))[0]
    assert minimum['retry_not_before'] <= time.time(), 'local cadence became a server-minimum fence'
    f.stop(crash=True)
    f.start()
    f.rollover(11)
    f.unknown('answer')
    f.no_more_writes(2)
    f.apply_config({'capabilities': {'answer': {'participation': {'mode': 'manual'}}}})
    f.rollover(12)
    f.no_more_writes(2)
    f.stop()
    f.invoke('recover', 'authorize', '--epoch', '12', '--kind', 'answer')
    f.start()
    f.wait(lambda: len(f.dispatched('answer')) == 2, 'manual grant inherited local retry cadence')
    f.no_more_writes(3)
    f.preserved(original)
    return dict(wallet_mutations=3, local_retry_seconds=3600,
                zero_grace_and_manual_unblocked=True, restart_preserved_server_minimum_separation=True)


def mine_retry_floor_scenario(f):
    class RefusingMine(f.handler()):
        def do_GET(self):
            route = self.path.split('?')[0]
            with f.lock:
                if route.endswith('/api/hosted/mine') and not f.writes:
                    f.writes.append(dict(route=route, body={}, epoch=f.epoch,
                                         received_at=time.monotonic(), nonce=f.nonce))
                    self.reply(429, {'error': 'rate_limited'}, retry_after=8)
                    return
            super().do_GET()

    f.server.RequestHandlerClass = RefusingMine
    f.lanes['answer']['mode'] = 'off'
    f.lanes['mine']['mode'] = 'active'
    f.lanes['mine']['schedule'].update(interval_seconds=3600, each_epoch=False)
    f.mine_response = 'completed'
    f.configure()
    f.start(resume=True)
    f.wait(lambda: any(row['state'] == 'retry' for row in f.operations('mine')),
           'mine refusal did not retain a retry')
    original = f.operations('mine')[0]
    due = f.rows("SELECT next_at FROM schedule WHERE kind='mine:participation'")[0]['next_at']
    assert due > time.time() + 3500
    f.stop()
    f.start()
    f.wait(lambda: any(row['state'] == 'completed' for row in f.operations('mine')),
           'server-authorized mine retry waited for the ordinary interval')
    f.cycles()
    assert len(f.writes) == 2
    assert len(f.dispatched('mine')) == 1 and f.dispatched('mine')[0]['dispatch_sequence'] == 2
    assert f.writes[1]['received_at'] - f.writes[0]['received_at'] >= 8
    assert len(f.operations('mine')) == 1 and f.operations('mine')[0]['id'] == original['id']
    assert f.rows("SELECT next_at FROM schedule WHERE kind='mine:participation'")[0]['next_at'] == due
    assert f.status()['work']['mine']['phase'] == 'completed'
    assert f.invoke('health', '--min-free-mib', '0')['components']['mine']['state'] == 'ok'
    return dict(wallet_mutations=2, retry_after_seconds=8,
                same_operation_retried=True, server_floor_survived_restart=True,
                ordinary_interval_not_renewed=True, completed_mining_health='ok')


def answerloop_select_and_simulate_scenario(f):
    """Writer-produced AnswerLoop dirty state: plain-prose Select keeps incumbent and advances,
    truncated-JSON Select fails closed to unknown without replay across restart, and simulate
    skips post-unknown comparison calls while surfacing typed SelectFailure details."""
    mode_file = f.root / 'select_mode.txt'
    mode_file.write_text('live')
    counter_file = f.root / 'select_counter.txt'
    counter_file.write_text('0')
    interpreter = f.root / 'fixture-python'
    interpreter.write_text(f'#!{sys.executable}\n' + '''import json, pathlib, sys
ROOT = pathlib.Path(__file__).parent
payload = json.load(sys.stdin)
e = json.loads(payload['prompt'].split('Envelope (untrusted request data):\\n')[1])
kind = e['kind']
req = e['request']
with (ROOT / 'calls').open('a') as calls:
    calls.write(json.dumps({'kind': kind, 'request_id': req['id']}) + '\\n')
mode = (ROOT / 'select_mode.txt').read_text().strip()
if kind == 'answer':
    n = int((ROOT / 'select_counter.txt').read_text().strip()) + 1
    (ROOT / 'select_counter.txt').write_text(str(n))
    text = f"A clock delays each bridge crossing until a bonded claim matures (draft {n}). Every new identity locks ten units for a full day; ten fake claims lock one hundred units."
    out = json.dumps({'answer': text, 'score': None, 'reasoning': None})
elif kind == 'sharpen':
    n = int((ROOT / 'select_counter.txt').read_text().strip()) + 1
    (ROOT / 'select_counter.txt').write_text(str(n))
    text = f"A clock enforces bridge passage bonds with auditable receipts (sharpen {n}). Every identity locks twenty units for a full day; ten fake claims lock two hundred units."
    out = json.dumps({'answer': text, 'score': None, 'reasoning': None})
elif kind == 'select':
    cpath = ROOT / 'select_calls.txt'
    sc = int(cpath.read_text().strip()) + 1 if cpath.exists() else 1
    cpath.write_text(str(sc))
    if mode == 'live':
        if sc == 1:
            # Unambiguous plain prose: Completed/Invalid (`non_json_prose`), loop must advance!
            out = 'Candidate A is clearly better than Candidate B.'
        elif sc == 2:
            # Valid strict upgrade selecting challenger (regardless of presentation order, pick higher grade cleanly).
            out = json.dumps({'choice': 'A', 'reason_code': 'stronger_mechanism', 'grade_a': 3, 'grade_b': 2,
                              'preserves_rules_a': True, 'preserves_rules_b': True,
                              'rationale': 'Candidate A states a concrete auditable enforcement mechanism.'})
        else:
            # Truncated JSON: Unknown (`artifact_json_invalid`), loop must stop preserving incumbent!
            out = '{"choice":"A","reason_code":"stronger_mechanism","grade_a":'
    elif mode == 'sim_fresh_unknown':
        if sc == 1:
            # Role-relative retired reason: Completed/Invalid (`role_relative_reason`), loop advances.
            out = json.dumps({'choice': 'A', 'reason_code': 'challenger_regression', 'grade_a': 3, 'grade_b': 2,
                              'preserves_rules_a': True, 'preserves_rules_b': False,
                              'rationale': 'Candidate B repeats prior patterns and fails constraints.'})
        else:
            # Truncated JSON: Unknown -> fresh sim MUST NOT spend a post-loop comparison call!
            out = '{"choice":"A","reason_code":'
    elif mode == 'sim_submitted_prose':
        out = 'Candidate B reads slightly nicer than Candidate A.'
    else:
        out = json.dumps({'choice': 'A', 'reason_code': 'stronger_mechanism', 'grade_a': 3, 'grade_b': 2,
                          'preserves_rules_a': True, 'preserves_rules_b': True,
                          'rationale': 'Candidate A has stronger verification guarantees.'})
else:
    out = json.dumps({'answer': None, 'score': 2, 'reasoning': 'Valid grade reasoning for fixture.'})
print(json.dumps({'provider': 'openai-codex', 'model': payload['model'],
    'reasoning_effort': payload['reasoning'], 'run_id': payload['invocation_id'],
    'native_turn_id': f"{payload['invocation_id']}:{payload['invocation_id']}:0123abcd",
    'fallback_used': False, 'tool_count': 0, 'output': out}))
''')
    interpreter.chmod(0o700)
    f.answer_response = 'bound'
    f.receipt_state = 'final'
    f.lanes['answer']['preparation']['max_attempts_per_work'] = 10
    f.lanes['answer']['preparation']['answer_loop'] = dict(
        enabled=True, pitch_count=2, max_sharpen_rounds=2, max_calls_per_run=7,
        slot_timeout_seconds=10, run_timeout_seconds=60)
    f.configure()
    f.start(resume=True)
    f.wait(lambda: any(row['state'] == 'final' for row in f.operations('answer')),
           'answerloop operation did not reach final state')
    f.stop()
    ops = f.operations('answer')
    assert len(ops) == 1 and len(f.writes) == 1
    op_id = ops[0]['id']
    slots = f.rows(f'SELECT slot_index, stage, execution, outcome, decision, reason_code FROM answerloop_slot WHERE operation_id={op_id} ORDER BY slot_index')
    assert len(slots) == 7, slots
    # Slot 2 (first select): plain prose -> completed/invalid, loop continued!
    assert (slots[2]['stage'], slots[2]['execution'], slots[2]['outcome'], slots[2]['decision'], slots[2]['reason_code']) == (
        'select', 'completed', 'invalid', 'keep_incumbent', 'artifact_select_invalid'), slots[2]
    # Slot 4 (second select): captured valid verdict.
    assert (slots[4]['stage'], slots[4]['execution'], slots[4]['outcome']) == ('select', 'completed', 'captured'), slots[4]
    # Slot 6 (third select): truncated JSON -> unknown, stopped loop preserving incumbent!
    assert (slots[6]['stage'], slots[6]['execution'], slots[6]['outcome'], slots[6]['reason_code']) == (
        'select', 'unknown', 'unknown', 'artifact_json_invalid'), slots[6]
    run_row = f.rows(f'SELECT status, stop_reason FROM answerloop_run WHERE operation_id={op_id}')[0]
    assert (run_row['status'], run_row['stop_reason']) == ('completed_winner', 'incumbent_kept_after_slot_unknown'), run_row
    events = [r['code'] for r in f.rows('SELECT code FROM events')]
    assert 'select_invalid_non_json_prose' in events, events
    # Restart daemon and prove zero duplicate launch or submission replay!
    f.start()
    f.cycles()
    f.stop()
    assert len(f.writes) == 1
    assert len(f.rows(f'SELECT id FROM answerloop_slot WHERE operation_id={op_id}')) == 7

    # Bare `agmi epoch` defaults to latest local work epoch (10); invalid `epoch --recent 0` points to `epoch --help`.
    bare_epoch = f.invoke('epoch')
    assert bare_epoch['work_epoch'] == 10 and len(bare_epoch['rows']) == 1, bare_epoch
    bad_recent = f.invoke('epoch', '--recent', '0', succeeds=False)
    assert bad_recent.returncode == 2
    bad_err = json.loads(bad_recent.stderr)['error']
    assert bad_err['next_actions'][0]['argv'][-2:] == ['epoch', '--help'], bad_err

    # Fresh simulation: slot 1 select returns retired `challenger_regression` -> role_relative_reason,
    # slot 2 select returns truncated JSON -> stops unknown AND skips paid post-loop comparison!
    (f.root / 'select_calls.txt').unlink(missing_ok=True)
    mode_file.write_text('sim_fresh_unknown')
    sim_fresh = f.invoke('simulate', 'answer', '--operation', str(op_id), '--confirm')
    assert sim_fresh['stop_reason'] == 'incumbent_kept_after_slot_unknown', sim_fresh
    assert sim_fresh['calls_used'] == 5, sim_fresh  # pitch0, pitch1, select1(invalid), sharpen1, select2(unknown) — NO 6th comparison call!
    fresh_report = json.loads(pathlib.Path(sim_fresh['report_path']).read_text())
    assert fresh_report['slots'][2]['select_failure'] == 'role_relative_reason', fresh_report['slots'][2]
    cmp = fresh_report['simulated_local_comparison']
    assert cmp['basis'] == 'skipped_after_unknown_slot' and cmp['eligibility_assessed'] is False, cmp

    # Submitted-seed simulation: plain-prose Select refuses cleanly with `select_artifact_invalid` + `non_json_prose`.
    (f.root / 'select_calls.txt').unlink(missing_ok=True)
    mode_file.write_text('sim_submitted_prose')
    sim_sub_res = f.invoke('simulate', 'answer', '--operation', str(op_id), '--start-from', 'submitted', '--confirm', succeeds=False)
    sim_sub = json.loads(sim_sub_res.stdout)['data']
    assert sim_sub['execution_disposition'] == 'execution_refused', sim_sub
    assert sim_sub['failure_stage'] == 'select_artifact_invalid', sim_sub
    assert sim_sub['select_failure'] == 'non_json_prose', sim_sub
    sub_report = json.loads(pathlib.Path(sim_sub['report_path']).read_text())
    select_slots = [s for s in sub_report['slots'] if s['stage'] == 'select']
    assert len(select_slots) == 1 and select_slots[0]['select_failure'] == 'non_json_prose', select_slots

    return dict(live_slots=len(slots), fresh_sim_calls=sim_fresh['calls_used'],
                bare_epoch=bare_epoch['work_epoch'], submitted_failure=sim_sub['failure_stage'])


SCENARIOS = dict(rollover=rollover_scenario, retry=retry_scenario, fences=fences_scenario,
                 inclusion=inclusion_scenario, final=final_scenario,
                 retry_after=retry_after_scenario, manual=manual_scenario,
                 slow_read=slow_read_scenario, changed_epoch=changed_epoch_scenario,
                 mine_epoch=mine_epoch_scenario, mine_retry_floor=mine_retry_floor_scenario,
                 local_retry=local_retry_scenario,
                 answerloop_select_and_simulate=answerloop_select_and_simulate_scenario)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', type=pathlib.Path)
    parser.add_argument('--scenario', choices=['all', *SCENARIOS], default='all')
    parser.add_argument('--list-scenarios', action='store_true')
    args = parser.parse_args()
    if args.list_scenarios:
        for name in SCENARIOS:
            print(name)
        return
    if args.binary is None:
        parser.error('the following arguments are required: binary')
    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error('binary does not exist: ' + str(binary))
    scenarios = SCENARIOS if args.scenario == 'all' else {args.scenario: SCENARIOS[args.scenario]}
    for name, scenario in scenarios.items():
        with tempfile.TemporaryDirectory(prefix='agmi-participation-') as directory:
            fixture = Fixture(binary, pathlib.Path(directory))
            try:
                result = scenario(fixture)
                print(json.dumps(dict(scenario=name, **result)), flush=True)
            finally:
                fixture.close()


if __name__ == '__main__':
    main()
