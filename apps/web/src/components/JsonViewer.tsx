import Editor from '@monaco-editor/react';
import { Check, Copy } from 'lucide-react';
import { useState } from 'react';

interface JsonViewerProps {
  value: string;
  language?: 'json' | 'plaintext';
  theme: 'light' | 'dark';
  height?: string;
  title?: string;
}

export function JsonViewer({
  value,
  language = 'json',
  theme,
  height = '520px',
  title,
}: JsonViewerProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-white dark:bg-slate-950">
      <div className="flex items-center justify-between px-4 py-2 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/70">
        <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
          {title ?? (language === 'json' ? 'JSON' : 'Plain Text')}
        </span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
        >
          {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <Editor
        height={height}
        language={language}
        value={value}
        theme={theme === 'dark' ? 'vs-dark' : 'light'}
        options={{
          readOnly: true,
          minimap: { enabled: false },
          fontSize: 13,
          lineNumbers: 'on',
          folding: true,
          scrollBeyondLastLine: false,
          wordWrap: 'on',
          find: {
            addExtraSpaceOnTop: false,
          },
        }}
      />
    </div>
  );
}
