import { Component, type ErrorInfo, type ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
}

export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('Terminal ErrorBoundary caught error:', error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen bg-[#000000] text-[#FFFFFF] p-4 text-[13px] leading-[1.5]">
          <div>[ERR: UPSTREAM_ERROR] Unhandled terminal exception:</div>
          <pre className="mt-2 whitespace-pre-wrap break-all text-[#FFFFFF]">
            {this.state.error.message}
          </pre>
        </div>
      );
    }
    return this.props.children;
  }
}
