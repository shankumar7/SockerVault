import { useCallback, useEffect, useRef, useState } from 'react'
import './index.css'
import { ApiError, defaultServer, deleteFile, downloadFile, health, listFiles, sha256, uploadFile } from './api'

const SESSION_KEY = 'socketvault'

function formatBytes(bytes) {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)))
  return `${(bytes / 1024 ** i).toFixed(i ? 1 : 0)} ${units[i]}`
}

const formatTime = (secs) =>
  new Date(secs * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })

function loadSession() {
  try {
    return JSON.parse(sessionStorage.getItem(SESSION_KEY)) || {}
  } catch {
    return {}
  }
}

function SignIn({ onSignIn }) {
  const saved = loadSession()
  const [server, setServer] = useState(saved.server || defaultServer)
  const [token, setToken] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    const url = server.trim().replace(/\/+$/, '')
    try {
      await listFiles(url, token.trim())
      onSignIn(url, token.trim())
    } catch (err) {
      setError(err instanceof ApiError && err.status === 401 ? 'Wrong access token.' : `Cannot reach the server at ${url}.`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="card narrow" onSubmit={submit}>
      <h2>Open your vault</h2>
      <p className="muted">The server prints its access token when it starts, or uses <code>SOCKETVAULT_TOKEN</code>.</p>
      <label className="input-group">
        <span>Server</span>
        <input value={server} onChange={(e) => setServer(e.target.value)} placeholder="http://localhost:8000" />
      </label>
      <label className="input-group">
        <span>Access token</span>
        <input type="password" value={token} onChange={(e) => setToken(e.target.value)} autoFocus autoComplete="off" />
      </label>
      {error && <p className="error">{error}</p>}
      <button className="btn wide" disabled={busy || !token.trim()}>{busy ? 'Checking…' : 'Open'}</button>
    </form>
  )
}

function Vault({ server, token, onSignOut }) {
  const [files, setFiles] = useState([])
  const [info, setInfo] = useState(null)
  const [uploads, setUploads] = useState([])
  const [message, setMessage] = useState(null)
  const [dragging, setDragging] = useState(false)
  const input = useRef(null)

  const say = (text, kind = 'ok') => setMessage({ text, kind })

  const refresh = useCallback(async () => {
    try {
      setFiles(await listFiles(server, token))
    } catch (err) {
      if (err.status === 401) onSignOut()
      else say(err.message, 'error')
    }
  }, [server, token, onSignOut])

  useEffect(() => {
    refresh()
    health(server).then(setInfo).catch(() => {})
  }, [server, refresh])

  async function send(list) {
    for (const file of list) {
      const id = `${file.name}-${Date.now()}`
      setUploads((u) => [...u, { id, name: file.name, progress: 0 }])
      try {
        if (info && file.size > info.max_size) throw new ApiError(413, `larger than the server's ${formatBytes(info.max_size)} limit`)
        const hash = await sha256(file)
        await uploadFile(server, token, file, hash, (p) =>
          setUploads((u) => u.map((x) => (x.id === id ? { ...x, progress: p } : x))))
        say(hash ? `Uploaded ${file.name}; the server confirmed its SHA-256.` : `Uploaded ${file.name}.`)
      } catch (err) {
        say(`${file.name}: ${err.message}`, 'error')
      } finally {
        setUploads((u) => u.filter((x) => x.id !== id))
      }
    }
    refresh()
  }

  async function download(name) {
    try {
      const verified = await downloadFile(server, token, name)
      say(verified ? `Downloaded ${name}; SHA-256 verified.` : `Downloaded ${name}.`)
    } catch (err) {
      say(`${name}: ${err.message}`, 'error')
    }
  }

  async function remove(name) {
    if (!window.confirm(`Delete ${name} from the vault?`)) return
    try {
      await deleteFile(server, token, name)
      say(`Deleted ${name}.`)
      refresh()
    } catch (err) {
      say(`${name}: ${err.message}`, 'error')
    }
  }

  const total = files.reduce((n, f) => n + f.size, 0)

  return (
    <div
      className={`card ${dragging ? 'dragging' : ''}`}
      onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => { e.preventDefault(); setDragging(false); send([...e.dataTransfer.files]) }}
    >
      <div className="header-actions">
        <div>
          <h2>Files</h2>
          <span className="muted">
            {files.length} {files.length === 1 ? 'file' : 'files'} · {formatBytes(total)}
            {info && <> · transfer port {info.tls ? <span className="badge">TLS</span> : <span className="badge warn">plain TCP</span>}</>}
          </span>
        </div>
        <div className="row">
          <button className="btn btn-secondary" onClick={refresh}>Refresh</button>
          <button className="btn btn-secondary" onClick={onSignOut}>Lock</button>
        </div>
      </div>

      <div className="drop" onClick={() => input.current.click()}>
        <input ref={input} type="file" multiple hidden onChange={(e) => { send([...e.target.files]); e.target.value = '' }} />
        <strong>Drop files here</strong> or click to choose
        <span className="muted small">Each file is checked with SHA-256 on arrival; a damaged upload is refused.</span>
      </div>

      {uploads.map((u) => (
        <div key={u.id} className="progress">
          <span>{u.name}</span>
          <div className="bar"><div style={{ width: `${Math.round(u.progress * 100)}%` }} /></div>
        </div>
      ))}
      {message && <p className={message.kind === 'error' ? 'error' : 'success'}>{message.text}</p>}

      <div className="table-wrapper">
        <table>
          <thead>
            <tr><th>Name</th><th>Size</th><th>SHA-256</th><th>Modified</th><th /></tr>
          </thead>
          <tbody>
            {files.map((f) => (
              <tr key={f.name}>
                <td className="name">{f.name}</td>
                <td className="nowrap">{formatBytes(f.size)}</td>
                <td><code className="hash" title={f.sha256} onClick={() => navigator.clipboard?.writeText(f.sha256)}>{f.sha256.slice(0, 12)}…</code></td>
                <td className="muted nowrap">{formatTime(f.modified)}</td>
                <td>
                  <div className="actions">
                    <button className="btn btn-secondary small" onClick={() => download(f.name)}>Download</button>
                    <button className="btn btn-danger" onClick={() => remove(f.name)}>Delete</button>
                  </div>
                </td>
              </tr>
            ))}
            {files.length === 0 && (
              <tr><td colSpan="5" className="empty">No files yet. Drop one above, or use <code>socketvault upload FILE</code>.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

export default function App() {
  const [session, setSession] = useState(() => {
    const s = loadSession()
    return s.token ? s : null
  })

  const signIn = (server, token) => {
    const s = { server, token }
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(s)) // gone when the tab closes
    setSession(s)
  }
  const signOut = useCallback(() => {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify({ server: session?.server }))
    setSession(null)
  }, [session?.server])

  return (
    <div className="container">
      <h1>SocketVault</h1>
      {session ? <Vault server={session.server} token={session.token} onSignOut={signOut} /> : <SignIn onSignIn={signIn} />}
    </div>
  )
}
