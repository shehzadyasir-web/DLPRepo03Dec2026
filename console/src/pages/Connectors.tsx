import PageHeader from "../components/PageHeader";

const CHANNELS = [
  { id: "email", name: "Email", detail: "Microsoft 365 / SMTP relay", connected: true },
  { id: "network", name: "Web", detail: "HTTPS proxy ICAP path", connected: true },
  { id: "endpoint", name: "USB & endpoint", detail: "Windows agents", connected: true },
  { id: "cloud", name: "Cloud storage", detail: "Simulated Graph connector", connected: false },
  { id: "clipboard", name: "Clipboard", detail: "Clipguard + extension", connected: true },
];

export default function ConnectorsPage() {
  return (
    <div>
      <PageHeader title="Connectors" description="Channel integrations for inspection and enforcement.">
        <button type="button" className="secondary">Connect</button>
      </PageHeader>
      <div className="card table-wrap">
        <table className="grid">
          <thead>
            <tr>
              <th>Channel</th>
              <th>Integration</th>
              <th>Status</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {CHANNELS.map((c) => (
              <tr key={c.id}>
                <td><strong>{c.name}</strong></td>
                <td className="muted">{c.detail}</td>
                <td>
                  <span className={`pill ${c.connected ? "status-active" : "medium"}`}>{c.connected ? "Active" : "Pending"}</span>
                </td>
                <td>
                  <button type="button" className="secondary" disabled={c.connected}>
                    {c.connected ? "Configure" : "Connect"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}