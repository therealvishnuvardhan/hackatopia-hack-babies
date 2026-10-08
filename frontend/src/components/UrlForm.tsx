import { useState } from "react";

interface Props { onSubmit: (repoUrl: string) => void; disabled?: boolean; }

export default function UrlForm({ onSubmit, disabled }: Props) {
  const [url, setUrl] = useState("https://github.com/example/demo-repo");
  return (
    <form
      className="url-form"
      onSubmit={(e) => { e.preventDefault(); onSubmit(url.trim()); }}
    >
      <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://github.com/org/repo" />
      <button type="submit" disabled={disabled || !url.trim()}>Run audit</button>
    </form>
  );
}
