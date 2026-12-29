using System;
using System.Management.Automation;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace Lithnet.ActiveDirectory.PasswordProtection.PowerShell
{
    public abstract class PasswordProtectionCmdletBase : PSCmdlet, IDisposable
    {
        private protected CancellationTokenSource token = new CancellationTokenSource();
        private bool disposedValue;

        protected override void StopProcessing()
        {
            this.token.Cancel();
        }

        /// <summary>
        /// Resolves a file system path parameter against the current PowerShell location, rather than the
        /// process working directory, and returns the fully qualified provider path. Wildcard characters
        /// are not expanded.
        /// </summary>
        private protected string ResolveFileSystemPath(string path, string parameterName)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                this.ThrowInvalidPath(new PSArgumentException($"The {parameterName} parameter cannot be empty", parameterName), path);
            }

            string resolvedPath = null;
            ProviderInfo provider = null;

            try
            {
                resolvedPath = this.SessionState.Path.GetUnresolvedProviderPathFromPSPath(path, out provider, out _);
            }
            catch (Exception ex) when (ex is RuntimeException || ex is ArgumentException || ex is NotSupportedException || ex is InvalidOperationException)
            {
                this.ThrowInvalidPath(new PSArgumentException($"The {parameterName} value '{path}' could not be resolved to a file system path. {ex.Message}", ex), path);
            }

            if (!string.Equals(provider?.Name, "FileSystem", StringComparison.OrdinalIgnoreCase))
            {
                this.ThrowInvalidPath(new PSArgumentException($"The {parameterName} value '{path}' is not a file system path", parameterName), path);
            }

            if (!IsFullyQualifiedFileSystemPath(resolvedPath))
            {
                this.ThrowInvalidPath(new PSArgumentException($"The {parameterName} value '{path}' is not a fully qualified local or UNC path", parameterName), path);
            }

            return resolvedPath;
        }

        private static bool IsFullyQualifiedFileSystemPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || path.IndexOf('\0') >= 0)
            {
                return false;
            }

            // Drive-rooted path such as C:\store. A drive-relative path such as C:store is not fully qualified.
            if (path.Length >= 3 && IsAsciiLetter(path[0]) && path[1] == ':' && IsDirectorySeparator(path[2]))
            {
                return true;
            }

            // UNC (\\server\share) and extended-length (\\?\) paths are fully qualified.
            // The Win32 device namespace (\\.\) is not a store or import file location.
            if (path.Length >= 3 && IsDirectorySeparator(path[0]) && IsDirectorySeparator(path[1]) && !IsDirectorySeparator(path[2]))
            {
                return !(path[2] == '.' && (path.Length == 3 || IsDirectorySeparator(path[3])));
            }

            return false;
        }

        private static bool IsAsciiLetter(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }

        private static bool IsDirectorySeparator(char c)
        {
            return c == '\\' || c == '/';
        }

        /// <summary>
        /// Runs an operation that reads or updates the open store, and reports an access denial or a file
        /// that is in use as a terminating error that names the store and the cause.
        /// </summary>
        private protected void InvokeStoreOperation(Action operation)
        {
            try
            {
                operation();
            }
            catch (Exception ex) when (!(ex is PipelineStoppedException) && !(ex is OperationCanceledException))
            {
                this.ThrowStoreOperationError(ex);
            }
        }

        private protected void ThrowIfStoreOperationFaulted(Task task, string sourceFile)
        {
            if (!task.IsFaulted)
            {
                return;
            }

            if (task.Exception == null)
            {
                throw new InvalidOperationException("A faulted task had no exception details");
            }

            this.ThrowStoreOperationError(task.Exception, sourceFile);
        }

        private protected void ThrowStoreOperationError(Exception ex, string sourceFile = null)
        {
            ErrorRecord record = StoreOperationError.CreateErrorRecord(ex, Global.Store?.GetPath(), sourceFile);

            if (record != null)
            {
                this.ThrowTerminatingError(record);
            }

            ExceptionDispatchInfo.Capture(StoreOperationError.Unwrap(ex)).Throw();
        }

        private void ThrowInvalidPath(PSArgumentException exception, string path)
        {
            this.ThrowTerminatingError(new ErrorRecord(exception, "InvalidPath", ErrorCategory.InvalidArgument, path));
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!this.disposedValue)
            {
                if (disposing)
                {
                }

                this.disposedValue = true;
            }
        }

        public void Dispose()
        {
            this.Dispose(disposing: true);
            GC.SuppressFinalize(this);
        }
    }
}
