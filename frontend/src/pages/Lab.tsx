import { useState, type FormEvent } from "react";
import { api } from "../api";
import {
  JsonImport,
  Notice,
  Panel,
  Tabs,
  errorMessage,
} from "../components/ui";

type Tab = "ad" | "passwords" | "wifi" | "binary";

const BLOODHOUND_SAMPLE = `[
  {
    "Properties": {
      "name": "svc_sql@LAB.TEST",
      "admincount": true,
      "hasspn": true
    }
  },
  { "Properties": { "name": "old_user@LAB.TEST", "enabled": false } }
]`;

const PINGCASTLE_SAMPLE = `[
  { "name": "Stale admin accounts", "severity": 85 },
  { "name": "Minor finding", "severity": "low" }
]`;

const WIFI_SAMPLE = `[
  {
    "ssid": "CorpWiFi",
    "bssid": "00:11:22:33:44:55",
    "encryption": "WPA2",
    "channel": 6,
    "signal": -55,
    "hidden": false
  }
]`;

const CAPA_SAMPLE = `{
  "rules": {
    "create process": {
      "meta": {
        "namespace": "host-interaction/process/create",
        "severity": "high",
        "attack": [{ "id": "T1106", "technique": "Native API" }],
        "description": "Creates a process"
      }
    }
  }
}`;

const YARA_SAMPLE = `[
  {
    "rule": "MalwareX",
    "tags": ["malware"],
    "meta": { "file": "sample.bin", "description": "Known family" }
  }
]`;

function asArray(value: unknown): unknown[] {
  if (!Array.isArray(value)) throw new Error("expected a JSON array");
  return value;
}

export default function Lab() {
  const [tab, setTab] = useState<Tab>("ad");
  return (
    <div className="stack">
      <Notice tone="warn">
        Isolated lab imports only. These endpoints ingest recorded results and
        never contact Active Directory, Wi-Fi sensors or the network directly.
      </Notice>
      <Tabs<Tab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "ad", label: "Active Directory" },
          { id: "passwords", label: "Password audit" },
          { id: "wifi", label: "Wi-Fi" },
          { id: "binary", label: "Binary analysis" },
        ]}
      />
      {tab === "ad" && <Ad />}
      {tab === "passwords" && <Passwords />}
      {tab === "wifi" && <Wifi />}
      {tab === "binary" && <Binary />}
    </div>
  );
}

function Ad() {
  return (
    <div className="grid-2">
      <Panel title="BloodHound import">
        <JsonImport
          label="BloodHound nodes"
          hint="Privileged/SPN accounts become findings."
          placeholder={BLOODHOUND_SAMPLE}
          onSubmit={async (value) => {
            const result = await api.importBloodhound(asArray(value));
            return `${result.imported} findings created`;
          }}
        />
      </Panel>
      <Panel title="PingCastle import">
        <JsonImport
          label="PingCastle rules"
          hint="Rule severity becomes finding severity."
          placeholder={PINGCASTLE_SAMPLE}
          onSubmit={async (value) => {
            const result = await api.importPingcastle(asArray(value));
            return `${result.imported} findings created`;
          }}
        />
      </Panel>
    </div>
  );
}

function Passwords() {
  const [target, setTarget] = useState("");
  const [hashes, setHashes] = useState("");
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ id: number; status: string; cracked: number } | null>(
    null,
  );

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    const list = hashes
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
    try {
      setResult(await api.passwordAudit(target, list, approved));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel
      title="Password audit"
      subtitle="hashcat on hashes from owned systems. Results are stored encrypted; plaintext is never returned or logged."
    >
      <form className="stack" onSubmit={submit}>
        <label className="field">
          <span className="field-label">Target (in scope)</span>
          <input
            placeholder="a.lab.test"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            required
          />
        </label>
        <label className="field">
          <span className="field-label">Hashes (one per line)</span>
          <textarea
            rows={5}
            value={hashes}
            onChange={(event) => setHashes(event.target.value)}
            spellCheck={false}
            placeholder="5f4dcc3b5aa765d61d8327deb882cf99"
          />
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={approved}
            onChange={(event) => setApproved(event.target.checked)}
          />
          I approve running hashcat for this target
        </label>
        <div className="row">
          <button
            type="submit"
            className="primary"
            disabled={busy || !approved || !hashes.trim()}
          >
            {busy ? "Running…" : "Start audit"}
          </button>
          <span className="muted small">
            Requires AUDIT_ENCRYPTION_KEY and the hashcat binary.
          </span>
        </div>
      </form>
      {error && <Notice tone="error">{error}</Notice>}
      {result && (
        <Notice tone="success">
          Audit #{result.id}: {result.status}, {result.cracked} cracked.
        </Notice>
      )}
    </Panel>
  );
}

function Wifi() {
  return (
    <Panel
      title="Wi-Fi import"
      subtitle="Observations from an external sensor; only in-scope SSIDs are kept."
    >
      <JsonImport
        label="Wi-Fi networks"
        hint="SSIDs must be present as scope entries."
        placeholder={WIFI_SAMPLE}
        onSubmit={async (value) => {
          const result = await api.importWifi(asArray(value));
          return Object.entries(result)
            .map(([key, count]) => `${key}: ${count}`)
            .join(", ");
        }}
      />
    </Panel>
  );
}

function Binary() {
  return (
    <div className="grid-2">
      <Panel title="capa import">
        <JsonImport
          label="capa report"
          hint="Capabilities become findings; ATT&CK ids are kept."
          placeholder={CAPA_SAMPLE}
          onSubmit={async (value) => {
            const result = await api.importCapa(value as Record<string, unknown>);
            return `${result.imported} findings created`;
          }}
        />
      </Panel>
      <Panel title="YARA import">
        <JsonImport
          label="YARA matches"
          hint="Matches become findings on the analysed sample."
          placeholder={YARA_SAMPLE}
          onSubmit={async (value) => {
            const result = await api.importYara(asArray(value));
            return `${result.imported} findings created`;
          }}
        />
      </Panel>
    </div>
  );
}
