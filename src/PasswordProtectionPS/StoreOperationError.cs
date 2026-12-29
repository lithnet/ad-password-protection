using System;
using System.IO;
using System.Linq;
using System.Management.Automation;

namespace Lithnet.ActiveDirectory.PasswordProtection.PowerShell
{
    /// <summary>
    /// Turns the exceptions raised by store operations into errors that tell the administrator what went wrong.
    /// Store updates run in parallel, so a single access or sharing failure otherwise surfaces as an
    /// AggregateException that only says "One or more errors occurred".
    /// </summary>
    internal static class StoreOperationError
    {
        internal const string AccessDeniedErrorId = "StoreAccessDenied";

        internal const string FileInUseErrorId = "StoreFileInUse";

        private const int ErrorSharingViolation = unchecked((int)0x80070020);

        private const int ErrorLockViolation = unchecked((int)0x80070021);

        /// <summary>
        /// Returns an error record when the exception is an access denial or a file sharing failure on a file
        /// in the store, and null for any other exception. A failure on the source file of an import is never
        /// reported as a store error, including when that file is saved inside the store folder.
        /// </summary>
        internal static ErrorRecord CreateErrorRecord(Exception ex, string storePath, string sourceFile = null)
        {
            if (ex == null || string.IsNullOrWhiteSpace(storePath))
            {
                return null;
            }

            string fullStorePath = GetFullPathOrNull(storePath)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (string.IsNullOrEmpty(fullStorePath))
            {
                return null;
            }

            string fullSourceFile = GetFullPathOrNull(sourceFile);

            foreach (Exception candidate in GetLeafExceptions(ex))
            {
                if (fullSourceFile != null && candidate.Message != null && candidate.Message.IndexOf(fullSourceFile, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    continue;
                }

                // The access and sharing exceptions carry the affected file only in their message. A failure on
                // another file, such as the import source file, is left to be reported as it is.
                if (candidate.Message == null || candidate.Message.IndexOf(fullStorePath + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    continue;
                }

                if (candidate is UnauthorizedAccessException)
                {
                    return CreateErrorRecord(
                        candidate,
                        AccessDeniedErrorId,
                        ErrorCategory.PermissionDenied,
                        fullStorePath,
                        $"Access was denied to the password store at {fullStorePath}. Check that your account has permission to modify the store folder and its files, then try again. {candidate.Message}");
                }

                if (candidate is IOException && (candidate.HResult == ErrorSharingViolation || candidate.HResult == ErrorLockViolation))
                {
                    return CreateErrorRecord(
                        candidate,
                        FileInUseErrorId,
                        ErrorCategory.ResourceBusy,
                        fullStorePath,
                        $"A file in the password store at {fullStorePath} is in use by another process. Identify the process using the file and retry after it releases the file. {candidate.Message}");
                }
            }

            return null;
        }

        /// <summary>
        /// Returns the single underlying exception when an AggregateException wraps exactly one, and the
        /// original exception otherwise.
        /// </summary>
        internal static Exception Unwrap(Exception ex)
        {
            if (ex is AggregateException aggregate)
            {
                AggregateException flattened = aggregate.Flatten();

                if (flattened.InnerExceptions.Count == 1)
                {
                    return flattened.InnerExceptions[0];
                }
            }

            return ex;
        }

        private static string GetFullPathOrNull(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return null;
            }

            try
            {
                return Path.GetFullPath(path);
            }
            catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException || ex is System.Security.SecurityException)
            {
                return null;
            }
        }

        private static Exception[] GetLeafExceptions(Exception ex)
        {
            if (ex is AggregateException aggregate)
            {
                return aggregate.Flatten().InnerExceptions.ToArray();
            }

            return new[] { ex };
        }

        private static ErrorRecord CreateErrorRecord(Exception ex, string errorId, ErrorCategory category, string storePath, string message)
        {
            return new ErrorRecord(ex, errorId, category, storePath)
            {
                ErrorDetails = new ErrorDetails(message)
            };
        }
    }
}
