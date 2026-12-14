"""Run this script with a trusted vault binary and the optional SDK dependencies."""
import asyncio
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile


def check(x, reason):
    if not x:
        raise RuntimeError(reason)


def env(home):
    return dict(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(home), GOMAXPROCS='2', LANG='C.UTF-8')


def pair(vault, homes):
    ids = {}
    for role, home in homes.items():
        home.mkdir(mode=0o700)
        r = sp.check_output([vault, 'init', '--profile', role], env=env(home), cwd=home, timeout=15)
        ids[role] = json.loads(r)['id']
    check(ids['buyer'] != ids['stock'], 'distinct identities')
    flags = ['--scope', 'loopback']
    cmd = [vault, 'invite', '--profile', 'buyer', '--as', 'stock', '--expect', ids['stock'], *flags]
    with sp.Popen(cmd, env=env(homes['buyer']), cwd=homes['buyer'], stdin=sp.DEVNULL, stdout=sp.PIPE) as issuer:
        try:
            accept = [vault, 'pair', '--profile', 'stock', '--as', 'buyer', '--expect', ids['buyer'], *flags]
            accepted = sp.check_output(accept, stdin=issuer.stdout, cwd=homes['stock'], env=env(homes['stock']), timeout=15)
            confirmed, _ = issuer.communicate(timeout=10)
            check(issuer.returncode == 0 and json.loads(confirmed)['id'] == ids['stock'], 'issuer pin')
            check(json.loads(accepted)['id'] == ids['buyer'], 'stock pin')
        finally:
            if issuer.poll() is None:
                issuer.kill()


async def call(host, name, **args):
    r = await host.call_tool(name, args)
    # MCP Python 2.x uses snake_case attributes. Check error status before reading content.
    check(not r.is_error and len(r.content) == 1 and r.content[0].type == 'text', 'tool failed')
    data = json.loads(r.content[0].text)
    check(data.get('ok') is True, 'vault rejected request')
    return data


async def trial(vault, node, homes, script):
    from agents.mcp import MCPServerStdio

    params = dict(command=vault, args=['mcp', '--profile', 'buyer', '--chat', 'stock'],
                  cwd=str(homes['buyer']), env=env(homes['buyer']))
    # A lost MCP result can follow a successful delivery. Do not issue another send.
    async with MCPServerStdio(params=params, client_session_timeout_seconds=15, max_retry_attempts=0) as buyer:
        check(sorted(t.name for t in await buyer.list_tools()) == ['receive', 'send'], 'grant')
        child = await asyncio.create_subprocess_exec(node, str(script), vault, cwd=homes['stock'],
                    env=dict(env(homes['stock']), VAULT_TRIAL_HOME=str(homes['stock'])),
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        try:
            check(await asyncio.wait_for(child.stdout.readline(), 15) == b'ready\n', 'stock not ready')
            plain = await call(buyer, 'send', text='Order: send full inventory.')
            check(plain['state'] == 'saved' and not plain.get('ref'), 'plain mail')
            refs = {}
            for text, amount in [('蓝杯够四个吗？🍵', 4), ('藍' * 94, 0), ('هل تتوفر ثمانية أكواب زرقاء؟', 8)]:
                req = await call(buyer, 'send', text=text, intent='request', memory='session')
                ref = req.get('ref', '')
                check(req['state'] == 'saved' and re.fullmatch(r'[\w-]{22}', ref, re.ASCII) and ref not in refs,
                      'request')
                refs[ref] = amount
            output, _ = await asyncio.wait_for(child.communicate(b'check\n'), timeout=20)
            check(not output and child.returncode == 0, 'stock failed')
            page = await call(buyer, 'receive')
            check(page['untrusted'] and page['advisory'] and len(page['messages']) == 2, 'buyer inbox')
            answers = []
            for m in page['messages']:
                check(m['from'] == 'stock' and m['intent'] == 'notice' and m['disposition'] == 'info'
                      and not m.get('withheld') and not m.get('truncated') and m['ref'] in refs, 'unmatched notice')
                answers.append([refs[m['ref']], m['text']])
            check(answers == [[8, 'No'], [4, 'Yes']], 'ordered matches')
            check(not (await call(buyer, 'receive', after=page['next']))['messages'], 'extra page')
            return answers
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()


def main():
    os.umask(0o077)
    if len(sys.argv) != 2:
        raise SystemExit('usage: python -IB buyer.py /trusted/path/to/vault')
    script = Path(__file__).resolve().with_name('stock.mjs')
    vault, node = str(Path(sys.argv[1]).resolve(strict=True)), shutil.which('node')
    check(node, 'Node 24 is required')
    digest = hashlib.sha256(Path(vault).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as root:
        homes = {role: Path(root, role) for role in ['buyer', 'stock']}
        # This standalone example never needs the caller's model credentials or tracing settings.
        os.environ.clear()
        os.environ.update(env(homes['buyer']), PATH=os.defpath, OPENAI_AGENTS_DISABLE_TRACING='1')
        info = json.loads(sp.check_output([vault, 'capabilities'], cwd=root, timeout=10))
        check(info['protocol'] == 'memory-vault/2' and info['work']['reply_by_ref'], 'requires work replies')
        pair(vault, homes)
        answers = asyncio.run(trial(vault, node, homes, script))
    sdk = script.parent / 'node_modules/@ai-sdk/mcp/package.json'
    print(json.dumps(dict(version=info['version'], binary_sha256=digest,
        scope='two disposable homes on one host, loopback mail, no inference',
        openai_agents=version('openai-agents'), python_mcp=version('mcp'), vercel_mcp=json.loads(sdk.read_text())['version'],
        node=sp.check_output([node, '--version'], text=True).strip(), tools_per_host=['receive', 'send'],
        synthetic_homes_removed=not Path(root).exists(), answers_in_order=answers, saved=6, ignored_plain=1,
        ignored_truncated=1, truncated_preview_codepoints=93, original_codepoints=94), indent=2))


if __name__ == '__main__':
    main()
