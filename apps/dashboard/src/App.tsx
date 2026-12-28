import { useEffect, useState, type FormEvent } from 'react'
import { getToken, setToken } from './api'
import { Nav } from './components/Nav'
import { Approvals } from './pages/Approvals'
import { InvestigationDetail } from './pages/InvestigationDetail'
import { InvestigationList } from './pages/InvestigationList'
import { Overview } from './pages/Overview'

function useHash() {
  const [hash, setHash] = useState(location.hash)
  useEffect(() => {
    const update = () => setHash(location.hash)
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])
  return hash
}

export default function App() {
  const hash = useHash()
  const [signedIn, setSignedIn] = useState(Boolean(getToken()))
  useEffect(() => {
    const out = () => setSignedIn(false)
    window.addEventListener('signed-out', out)
    return () => window.removeEventListener('signed-out', out)
  }, [])

  function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const token = new FormData(event.currentTarget).get('token')
    if (typeof token === 'string' && token.trim()) {
      setToken(token.trim())
      setSignedIn(true)
    }
  }

  if (!signedIn)
    return (
      <main className="mx-auto max-w-sm px-4 py-16">
        <h1 className="text-2xl font-semibold">CyberShield AI</h1>
        <form onSubmit={signIn} className="mt-6 space-y-3">
          <label className="block">
            API token
            <input
              name="token"
              type="password"
              required
              className="mt-1 block w-full rounded-md border border-line bg-base-800 p-2"
            />
          </label>
          <p className="text-sm text-muted">It is API_TOKEN in your .env file.</p>
          <button className="button">Open dashboard</button>
        </form>
      </main>
    )

  const id = hash.match(/^#\/investigations\/([\w-]+)$/)?.[1]
  return (
    <>
      <Nav hash={hash} />
      {hash === '#/approvals' ? (
        <Approvals />
      ) : hash === '#/overview' ? (
        <Overview />
      ) : id ? (
        <InvestigationDetail key={id} id={id} />
      ) : (
        <InvestigationList />
      )}
    </>
  )
}
