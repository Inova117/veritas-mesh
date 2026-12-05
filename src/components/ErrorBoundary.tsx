import React from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, message: error.message || 'Unexpected runtime rendering error.' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#FAFAFA] flex items-center justify-center p-6">
          <div className="max-w-md w-full bg-white border border-[#E4E4E7] rounded-md p-6 space-y-3 shadow-[0_1px_2px_rgba(0,0,0,0.04)]">
            <div className="flex items-center gap-2 text-[#DC2626] font-semibold text-sm">
              <AlertTriangle className="w-4 h-4" />
              <span>Veritas Mesh UI Recovery</span>
            </div>
            <p className="text-xs text-[#52525B] font-mono break-words">{this.state.message}</p>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false, message: '' })}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#09090B] text-white text-xs font-medium hover:bg-[#27272A] cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reload Workbench
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
