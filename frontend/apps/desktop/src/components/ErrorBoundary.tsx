// Catches render errors so one misbehaving view doesn't blank the whole app.
// Every view is mounted at once, so each needs its own boundary.

import React from "react";

interface Props {
  /** The view's name. Without one, the boundary covers the whole window. */
  name?: string;
  children: React.ReactNode;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    console.error(`${this.props.name ?? "Artemis"} failed to render:`, error, info);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    const { name } = this.props;
    return (
      <div role="alert" className="h-full w-full flex items-center justify-center bg-bg-0 p-6 overflow-auto">
        <div className="max-w-lg min-w-0 bg-bg-1 border border-err/50 rounded p-5 text-sm">
          <h2 className="text-err font-semibold mb-2">
            {name ?? "Artemis"} could not be displayed
          </h2>
          <p className="text-fg-1 mb-3">
            {name
              ? "The other views still work. Reloading this one discards unsaved input in it."
              : "The proxy and other background work are not affected. Reloading discards unsaved input."}
          </p>
          <pre className="text-2xs font-mono bg-bg-0 border border-bg-3 rounded p-2 overflow-auto max-h-48 text-fg-2 whitespace-pre-wrap">
            {error.message}
          </pre>
          <button
            onClick={() => (name ? this.setState({ error: null }) : window.location.reload())}
            className="mt-3 px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15"
          >
            {name ? "Reload view" : "Reload"}
          </button>
        </div>
      </div>
    );
  }
}
