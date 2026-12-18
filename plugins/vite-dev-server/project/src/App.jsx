import { useEffect, useState } from 'react'
import { getSummary, getTransfers } from './api.js'
import './App.css'

// TODO: merchant id from the session once SSO lands (MD-41); hardcoded test merchant for now
const MERCHANT_ID = 'MER-20417'

const money = (minor, currency = 'GBP') =>
  new Intl.NumberFormat('en-GB', { style: 'currency', currency }).format(minor / 100)

function SummaryCards({ summary }) {
  if (!summary) return null
  return (
    <div className="cards">
      <div className="card">
        <h3>Volume (30 days)</h3>
        <p>{money(summary.volume_30d)}</p>
      </div>
      <div className="card">
        <h3>Transfers</h3>
        <p>{summary.count_30d}</p>
      </div>
      <div className="card">
        <h3>Next payout</h3>
        <p>{money(summary.next_payout)}</p>
      </div>
    </div>
  )
}

function App() {
  const [summary, setSummary] = useState(null)
  const [transfers, setTransfers] = useState([])
  const [error, setError] = useState(null)

  useEffect(() => {
    getSummary(MERCHANT_ID).then(setSummary).catch((e) => setError(e.message))
    getTransfers(MERCHANT_ID)
      .then((r) => setTransfers(r.items ?? []))
      .catch((e) => setError(e.message))
  }, [])

  return (
    <>
      <header>
        <h1>Merchant dashboard</h1>
        <span className="env">dev</span>
      </header>
      {error && <p className="error">Could not load data: {error}</p>}
      <SummaryCards summary={summary} />
      <table>
        <thead>
          <tr>
            <th>Reference</th>
            <th>Created</th>
            <th>Amount</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {transfers.map((t) => (
            <tr key={t.reference}>
              <td>{t.reference}</td>
              <td>{new Date(t.created_at).toLocaleString('en-GB')}</td>
              <td>{money(t.amount, t.currency)}</td>
              <td>{t.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  )
}

export default App
