import { Component, type ErrorInfo, type ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public state: ErrorBoundaryState = {
    hasError: false,
    message: '',
  };

  public static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || 'Erro inesperado na interface.',
    };
  }

  public componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('SentinelaWeb ErrorBoundary:', error, info);
  }

  public render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[#0B0F17] p-6 text-slate-100">
          <div className="max-w-lg rounded-xl border border-red-500/40 bg-[#111827] p-6 space-y-3">
            <h1 className="font-display text-lg font-semibold text-red-300">
              Algo interrompeu a visualização
            </h1>
            <p className="text-xs leading-relaxed text-slate-300">{this.state.message}</p>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false, message: '' })}
              className="rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500"
            >
              Recarregar Interface
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
