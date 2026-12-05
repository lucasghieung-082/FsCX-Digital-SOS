import React, { Component, ReactNode, ErrorInfo } from 'react';

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

interface ErrorBoundaryProps {
  children: ReactNode;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, errorMessage: '' };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, errorMessage: error.message ?? 'Đã xảy ra lỗi không mong muốn.' };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('ErrorBoundary caught an error:', error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return (
        <section className="mx-auto max-w-2xl space-y-6 py-12">
          <div className="text-center">
            <h1 className="text-2xl font-bold text-red-400">Lỗi hiển thị trang</h1>
            <p className="mt-2 text-slate-300">{this.state.errorMessage}</p>
            <button
              onClick={() => window.location.reload()}
              className="mt-4 inline-flex rounded-xl bg-fscx-orange px-5 py-2 text-sm font-semibold text-white hover:bg-fscx-orange-hover"
            >
              Tải lại trang
            </button>
          </div>
        </section>
      );
    }
    return this.props.children;
  }
}
