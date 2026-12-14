// Offline tests of our trusted generator. Only run on a locally built fixture.
// A Node VM is not a security boundary for downloaded HTML.
import fs from 'node:fs'
import vm from 'node:vm'
import assert from 'node:assert/strict'
import { createHash, webcrypto } from 'node:crypto'
import { join } from 'node:path'
const [htmlPath, releaseDir, evidencePath] = process.argv.slice(2)
const html = fs.readFileSync(htmlPath, 'utf8')
const calc = (d) => createHash('sha256').update(d).digest('hex')
const manifest = JSON.parse(fs.readFileSync(join(releaseDir, 'manifest.json')))
const assets = html.match(/<script id="assets" type="application\/json">([\s\S]*?)<\/script>/)[1]
const code = html.match(/<script>([\s\S]*?)<\/script>/)[1]
assert(html.includes("script-src 'sha256-" + createHash('sha256').update(code).digest('base64') + "'"))
assert(html.includes("connect-src 'none'") && !html.includes('%%'))
assert.equal((html.match(/<script\b/g) || []).length, 2)
assert.deepEqual(manifest.archives, JSON.parse(assets))
assert(html.includes('/releases/tag/' + manifest.version))
const elems = new Map()
class Item {
  constructor(id) {
    this.children = []
    this.id = id
    this.textContent = ''
    this.value = ''
    this.classList = { toggle() {} }
    if (id) elems.set(id, this)
  }
  append(...items) {
    for (const e of items) this.appendChild(e)
  }
  appendChild(e) {
    this.children.push(e)
    if (e.id) elems.set(e.id, e)
  }
  replaceChildren(...rows) {
    this.children = rows
    this.value = rows[0]?.value ?? ''
  }
  focus() {
    this.focused = true
  }
  setAttribute(k, v) {
    this[k] = v
  }
  removeAttribute(k) {
    delete this[k]
  }
}
for (const [, id] of html.matchAll(/\bid="([^"]+)"/g)) {
  assert(!elems.has(id))
  new Item(id)
}
function elem(id) {
  assert(elems.has(id), id)
  return elems.get(id)
}
elem('assets').textContent = assets
const doc = { documentElement: {}, getElementById: elem, createElement: () => new Item() }
const Option = class {
  constructor(text, value) {
    this.text = text
    this.value = value
  }
}
let copied = ''
const sandbox = vm.createContext({
  document: doc,
  Option,
  crypto: webcrypto,
  navigator: {
    clipboard: {
      writeText: (text) => {
        copied = text
      },
    },
  },
})
vm.runInContext(code, sandbox, { timeout: 1000 })
const val = (id, x) => {
  const e = elem(id)
  assert(e.children.some((k) => k.value === x))
  e.value = x
  e.onchange()
}
const click = (id) => elem(id).onclick()
const text = (id) => elem(id).textContent
const checked = new Set(),
  patches = {},
  commands = {}
function dshConfig(path, args) {
  return [
    '- insert:',
    '    - id: memory-vault',
    "      name: '@deepseek-ai/dsh-mcp-client'",
    '      config:',
    '        serverName: memoryVault',
    '        transport: stdio',
    '        command: ' + JSON.stringify(path),
    '        args: ' + JSON.stringify(args),
  ].join('\n')
}
let cases = 0,
  tamper = 0,
  wrong = 0,
  paths = 0,
  invalidPaths = 0,
  transitions = 0,
  clipboard = 0
function load(file) {
  const bytes = fs.readFileSync(join(releaseDir, file))
  return new File([bytes], file)
}
async function check(f, good) {
  elem('file').files = [f]
  await elem('file').onchange()
  assert.equal(elem('feedback').className, good ? 'ok' : 'bad')
  assert.equal(elem('copy').disabled, !good)
}
assert.equal(elem('download').href, undefined)
for (const lang of ['zh-CN', 'en']) {
  if (doc.documentElement.lang !== lang) await click('lang')
  assert.equal(doc.documentElement.lang, lang)
  for (const task of ['session', 'keep', 'read', 'mail']) {
    if (task === 'read') await click('task-session') // start the general read example without a preceding bundle
    await click('task-' + task)
    const clients = elem('client').children.map((c) => c.value)
    assert.deepEqual(
      [...clients],
      task === 'mail'
        ? ['terminal']
        : ['terminal', 'codex', 'copilot', 'dsh', 'vscode', 'mcp', ...(task === 'keep' ? ['mcpb'] : [])],
    )
    for (const client of clients)
      for (const platform of ['linux', 'windows', 'darwin'])
        for (const cpu of ['amd64', 'arm64']) {
          val('client', client)
          val('os', platform)
          val('cpu', cpu)
          const root = manifest.archives.find((r) => r.platform === platform + '-' + cpu)
          const pack = client === 'mcpb' ? root.mcpb : root
          assert.equal(text('filename'), pack.file)
          assert.equal(text('hash'), pack.sha256)
          assert.equal(
            elem('download').href,
            'https://github.com/qh-work/memory-vault-sync/releases/download/' +
              manifest.version +
              '/' +
              pack.file,
          )
          const config = text('config'),
            win = platform === 'windows'
          const args =
            task === 'session'
              ? ['mcp', '--session']
              : ['mcp', '--profile', 'atlasdemo', ...(task === 'read' ? [] : ['--notes'])]
          if (client === 'dsh') {
            assert.equal(config, dshConfig(win ? 'C:/Tools/Memory Vault/vault.exe' : '/absolute/path/to/vault', args))
            assert.match(text('story'), /--patch .\/trial\.cordis\.yml/)
            if (task === 'read') {
              assert.match(text('expect'), /file_missing/)
              assert.match(text('story'), /mcp__memoryVault__recall/)
            }
          }
          if (['vscode', 'copilot', 'mcp'].includes(client)) {
            let key = client === 'vscode' ? 'servers' : 'mcpServers'
            let def = { command: win ? 'C:/Tools/Memory Vault/vault.exe' : '/absolute/path/to/vault', args }
            if (client !== 'mcp') def.type = 'stdio'
            if (client === 'copilot') def.tools = task === 'read' ? ['recall'] : ['recall', 'remember']
            assert.deepEqual(JSON.parse(config), { [key]: { memoryVault: def } })
          }
          assert.equal(elem('continue').hidden, task !== 'keep')
          if (client === 'terminal') {
            if (['session', 'keep'].includes(task))
              assert(text('expect').includes('ok') && text('expect').includes('saved'))
            commands[platform + '/' + task] = config
            assert.equal(config.includes('"remember"'), ['session', 'keep'].includes(task))
          }
          if (client === 'codex')
            assert.equal(
              config,
              'codex mcp add memory-vault -- "' +
                (win ? 'C:/Tools/Memory Vault/vault.exe' : '/absolute/path/to/vault') +
                '" ' +
                args.join(' '),
            )
          if (client === 'mcpb') assert(config.includes('Atlas C14') && config.includes('Atlas B12'))
          assert.equal((config + text('expect')).includes('if_rev'), task === 'keep' && client !== 'terminal')
          await click('copy')
          assert.equal(copied, config)
          clipboard++
          const field = elem('local-path')
          const use = ['vscode', 'copilot', 'mcp', 'dsh'].includes(client)
          assert.equal(elem('path-wrap').hidden, !use)
          if (use) {
            const name = win ? 'C:/Tools/资料夹 [A]/vault.exe' : '/opt/资料夹 [A]/vault'
            field.value = win ? name.replaceAll('/', '\\') : name
            field.oninput()
            const key = client === 'vscode' ? 'servers' : 'mcpServers'
            if (client === 'dsh') {
              assert.equal(text('config'), dshConfig(name, args))
              patches[platform + '/' + task] = text('config')
            } else assert.equal(JSON.parse(text('config'))[key].memoryVault.command, name)
            assert(!elem('copy').disabled)
            await click('copy')
            const last = copied
            assert.equal(copied, text('config'))
            assert(!elem('download').href.includes('资料夹'))
            paths++
            for (const bad of [
              'vault',
              '../vault',
              '//mnt/vault',
              '/opt/../vault',
              '/opt/$HOME/vault',
              '/opt/root"oops/vault',
              'C:/Temp/NUL/vault.exe',
              'C:/one/%USERNAME%/vault.exe',
              'C:/Tools/vault.bat',
              name + '; pwd',
            ]) {
              field.value = bad
              field.oninput()
              assert(elem('copy').disabled)
              assert.equal(text('config'), '')
              await click('copy')
              assert.equal(copied, last)
              invalidPaths++
            }
            field.value = ''
            field.oninput()
            assert.equal(text('config'), config)
            assert(!elem('copy').disabled)
          }
          if (!checked.has(pack.file)) {
            const f = load(pack.file)
            assert.equal(calc(Buffer.from(await f.arrayBuffer())), pack.sha256)
            await check(f, true)
            const bad = Buffer.from(await f.arrayBuffer())
            bad[100] ^= 1
            await check(new File([bad], pack.file), false)
            const warning = text('feedback')
            copied = ''
            await click('lang')
            assert.match(text('feedback'), /请勿运行|Do not run/)
            assert.notEqual(text('feedback'), warning)
            await click('copy')
            assert.equal(copied, '')
            await click('lang')
            assert.equal(text('feedback'), warning)
            assert(elem('copy').disabled)
            tamper++
            await check(new File([bad.subarray(0, 10)], pack.file), false)
            wrong++
            await check(f, true)
            checked.add(pack.file)
          }
          cases++
        }
  }
  for (const host of ['terminal', 'codex', 'mcp', 'dsh', 'vscode', 'copilot', 'mcpb']) {
    await click('task-keep')
    val('client', host)
    await click('continue')
    assert(elem('task-read').focused)
    assert.equal(elem('task-read')['aria-pressed'], 'true')
    assert(text('filename').endsWith('.zip'))
    assert(!text('config').includes('--notes'))
    assert(text('config').includes(host === 'mcpb' ? 'mcpb-notes' : 'atlasdemo'))
    assert(!text('config').includes('remember'))
    if (host === 'mcpb') assert(text('priv').includes('mcpb-notes') && text('priv').includes('ZIP'))
    if (!['terminal', 'mcpb'].includes(host)) {
      assert.match(text('story'), /重启工具进程|Restart the tool process/)
      assert.match(text('story'), /只列出 recall|lists only recall/)
      assert.match(text('story'), /不会撤销|writer enabled/)
    }
    transitions++
  }
  await click('task-keep')
  val('client', 'mcpb')
  await click('task-session')
  assert.equal(elem('client').value, 'terminal')
  assert.equal(text('feedback'), '')
}
assert.equal(checked.size, 12)
assert.equal(cases, 240)
assert.deepEqual([transitions, paths, invalidPaths], [14, 144, 1440])
let resolve
const f = load(text('filename'))
const pending = new Promise((r) => (resolve = r))
elem('file').files = [{ size: f.size, arrayBuffer: () => pending }]
const done = elem('file').onchange()
assert(elem('copy').disabled)
val('client', 'mcp')
assert(elem('copy').disabled)
assert.match(text('feedback'), /核对|Checking/)
val('os', 'linux')
resolve(await f.arrayBuffer())
await done
assert.equal(text('feedback'), '')
assert(!elem('copy').disabled)
const next = load(text('filename'))
await check(new File(['short'], next.name), false)
await click('task-keep')
elem('local-path').value = '/opt/vault'
elem('local-path').oninput()
assert(elem('copy').disabled)
await check(next, true)
assert(!elem('copy').disabled)
const report = {
  fixture: 'Offline Node.js unit test with isolated form objects. No browser or real clipboard.',
  engine: process.version,
  html_sha256: calc(Buffer.from(html)),
  config_combinations: cases,
  assets_checked: [...checked].sort(),
  wrong_lengths_rejected: wrong,
  same_size_alterations_rejected: tamper,
  languages: ['zh-CN', 'en'],
  copy_checks: clipboard,
  read_only_transitions: transitions,
  paths_checked: paths,
  invalid_paths_rejected: invalidPaths,
  old_selection_ignored: true,
  copy_paused_on_mismatch: true,
  patches,
  commands,
}
if (evidencePath) fs.writeFileSync(evidencePath, JSON.stringify(report, null, 2) + '\n')
console.log(cases, checked.size, wrong + tamper)
