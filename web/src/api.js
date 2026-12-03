// Talks to the C server's HTTP API (server/src/http.c).

export const defaultServer = import.meta.env.VITE_API_URL || `http://${window.location.hostname}:8000`

export class ApiError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

async function check(res) {
  if (res.ok) return res
  let message = `${res.status} ${res.statusText}`
  try {
    message = (await res.json()).error || message
  } catch {
    /* not JSON */
  }
  throw new ApiError(res.status, message)
}

const auth = (token) => ({ Authorization: `Bearer ${token}` })
const filePath = (server, name) => `${server}/api/files/${encodeURIComponent(name)}`

export async function health(server) {
  return (await check(await fetch(`${server}/api/health`))).json()
}

export async function listFiles(server, token) {
  return (await check(await fetch(`${server}/api/files`, { headers: auth(token) }))).json()
}

export async function deleteFile(server, token, name) {
  await check(await fetch(filePath(server, name), { method: 'DELETE', headers: auth(token) }))
}

/** SHA-256 as hex, or null where the browser does not allow it (plain http on a LAN address). */
export async function sha256(blob) {
  if (!window.crypto?.subtle) return null
  const digest = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer())
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/** Upload with progress. The server refuses the file if it arrives with a different SHA-256. */
export function uploadFile(server, token, file, hash, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('PUT', filePath(server, file.name))
    xhr.setRequestHeader('Authorization', `Bearer ${token}`)
    if (hash) xhr.setRequestHeader('X-SHA256', hash)
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total)
    xhr.onload = () => {
      let body = {}
      try {
        body = JSON.parse(xhr.responseText)
      } catch {
        /* empty */
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body)
      else reject(new ApiError(xhr.status, body.error || `upload failed (${xhr.status})`))
    }
    xhr.onerror = () => reject(new ApiError(0, 'cannot reach the server'))
    xhr.send(file)
  })
}

/** Download, check the SHA-256 the server sent, then save. Returns true when it was verified. */
export async function downloadFile(server, token, name) {
  const res = await check(await fetch(filePath(server, name), { headers: auth(token) }))
  const blob = await res.blob()
  const expected = res.headers.get('X-SHA256')
  const actual = await sha256(blob)
  if (expected && actual && expected !== actual) throw new ApiError(0, 'SHA-256 does not match; download discarded')
  const url = URL.createObjectURL(blob)
  const a = Object.assign(document.createElement('a'), { href: url, download: name })
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  return Boolean(expected && actual)
}
