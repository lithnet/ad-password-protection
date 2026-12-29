using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.AccessControl;
using System.Security.Principal;
using Lithnet.ActiveDirectory.PasswordProtection;
using Lithnet.ActiveDirectory.PasswordProtection.PowerShell;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace ManagedUnitTests
{
    /// <summary>
    /// Runs the store cmdlets in a runspace against a store whose files are locked by another handle
    /// or whose folders deny write access, and checks the error the administrator sees.
    /// </summary>
    [TestClass]
    public class StoreOperationErrorTests
    {
        private const string Word = "tangerine";
        private const string Password = "Store-Error-Probe-1!";
        private const string SecondPassword = "Store-Error-Probe-2!";
        private const string ThirdPassword = "Store-Error-Probe-3!";

        private static Runspace runspace;

        private string testRoot;
        private string storePath;
        private string wordFile;
        private string passwordFile;

        [ClassInitialize]
        public static void Initialize(TestContext context)
        {
            InitialSessionState state = InitialSessionState.CreateDefault();
            state.ImportPSModule(new[] { typeof(OpenStore).Assembly.Location });
            runspace = RunspaceFactory.CreateRunspace(state);
            runspace.Open();
        }

        [ClassCleanup]
        public static void Cleanup()
        {
            runspace?.Dispose();
        }

        [TestInitialize]
        public void CreateStore()
        {
            this.testRoot = Path.Combine(Path.GetTempPath(), "lpp-store-errors-" + Guid.NewGuid().ToString("N"));
            this.storePath = Path.Combine(this.testRoot, "store");
            this.wordFile = Path.Combine(this.testRoot, "words.txt");
            this.passwordFile = Path.Combine(this.testRoot, "passwords.txt");

            Directory.CreateDirectory(this.storePath);
            File.WriteAllText(this.wordFile, Word + "\r\n");
            File.WriteAllText(this.passwordFile, Password + "\r\n");

            this.OpenStore();
        }

        [TestCleanup]
        public void RemoveStore()
        {
            SyncHashesFromHibp.CreateDownloader = (store, proxy) => new HibpDownloader(store, proxy);

            try
            {
                if (this.testRoot != null && Directory.Exists(this.testRoot))
                {
                    this.SetWriteDenied(false);
                    Directory.Delete(this.testRoot, true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        [TestMethod]
        public void StoreUpdatesSucceedWhenTheStoreIsWritable()
        {
            Invoke("Add-BannedWord -Value $args[0]", Word);
            Invoke("Add-CompromisedPassword -Value $args[0]", Password);
            Invoke("Import-BannedWords -Filename $args[0]", this.wordFile);
            Invoke("Import-CompromisedPasswords -Filename $args[0]", this.passwordFile);

            Assert.IsTrue(InvokeBoolean("Test-IsBannedWord -Value $args[0]", Word));
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", Password));

            Invoke("Remove-BannedWord -Value $args[0]", Word);
            Invoke("Remove-CompromisedPassword -Value $args[0]", Password);

            Assert.IsFalse(InvokeBoolean("Test-IsBannedWord -Value $args[0]", Word));
            Assert.IsFalse(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", Password));
        }

        [TestMethod]
        public void AddBannedWordReportsLockedStoreFile()
        {
            Invoke("Add-BannedWord -Value $args[0]", Word);

            using (this.LockStoreFile("v3\\w"))
            {
                this.AssertFileInUse("Add-BannedWord -Value $args[0]", Word);
            }
        }

        [TestMethod]
        public void RemoveBannedWordReportsLockedStoreFile()
        {
            Invoke("Add-BannedWord -Value $args[0]", Word);

            using (this.LockStoreFile("v3\\w"))
            {
                this.AssertFileInUse("Remove-BannedWord -Value $args[0]", Word);
            }
        }

        [TestMethod]
        public void AddCompromisedPasswordReportsLockedStoreFile()
        {
            Invoke("Add-CompromisedPassword -Value $args[0]", Password);

            using (this.LockStoreFile("v3\\p"))
            {
                this.AssertFileInUse("Add-CompromisedPassword -Value $args[0]", Password);
            }
        }

        [TestMethod]
        public void RemoveCompromisedPasswordReportsLockedStoreFile()
        {
            Invoke("Add-CompromisedPassword -Value $args[0]", Password);

            using (this.LockStoreFile("v3\\p"))
            {
                this.AssertFileInUse("Remove-CompromisedPassword -Value $args[0]", Password);
            }
        }

        [TestMethod]
        public void ImportCompromisedPasswordsReportsLockedStoreFile()
        {
            Invoke("Add-CompromisedPassword -Value $args[0]", Password);

            // Start from a newly opened store, as an import in a new session does.
            this.OpenStore();

            using (this.LockStoreFile("v3\\p"))
            {
                this.AssertFileInUse("Import-CompromisedPasswords -Filename $args[0]", this.passwordFile);
            }
        }

        [TestMethod]
        public void ImportBannedWordsReportsLockedStoreFile()
        {
            Invoke("Add-BannedWord -Value $args[0]", Word);
            this.OpenStore();

            using (this.LockStoreFile("v3\\w"))
            {
                this.AssertFileInUse("Import-BannedWords -Filename $args[0]", this.wordFile);
            }
        }

        [TestMethod]
        public void AddBannedWordReportsAccessDenied()
        {
            this.SetWriteDenied(true);
            this.AssertAccessDenied("Add-BannedWord -Value $args[0]", Word);
        }

        [TestMethod]
        public void RemoveBannedWordReportsAccessDenied()
        {
            Invoke("Add-BannedWord -Value $args[0]", Word);
            this.SetWriteDenied(true);
            this.AssertAccessDenied("Remove-BannedWord -Value $args[0]", Word);
        }

        [TestMethod]
        public void AddCompromisedPasswordReportsAccessDenied()
        {
            this.SetWriteDenied(true);
            this.AssertAccessDenied("Add-CompromisedPassword -Value $args[0]", Password);
        }

        [TestMethod]
        public void ImportCompromisedPasswordsReportsAccessDenied()
        {
            this.SetWriteDenied(true);
            this.AssertAccessDenied("Import-CompromisedPasswords -Filename $args[0]", this.passwordFile);
        }

        [TestMethod]
        public void ImportBannedWordsReportsAccessDenied()
        {
            this.SetWriteDenied(true);
            this.AssertAccessDenied("Import-BannedWords -Filename $args[0]", this.wordFile);
        }

        [TestMethod]
        public void StoreCanBeUpdatedAfterTheLockIsReleased()
        {
            Invoke("Add-BannedWord -Value $args[0]", Word);

            using (this.LockStoreFile("v3\\w"))
            {
                this.AssertFileInUse("Remove-BannedWord -Value $args[0]", Word);
            }

            this.OpenStore();
            Invoke("Remove-BannedWord -Value $args[0]", Word);

            Assert.IsFalse(InvokeBoolean("Test-IsBannedWord -Value $args[0]", Word));
        }

        [TestMethod]
        public void RetriedImportCommitsItsDataAndPreservesTheExistingStore()
        {
            Invoke("Add-CompromisedPassword -Value $args[0]", Password);
            this.OpenStore();

            File.WriteAllText(this.passwordFile, Password + "\r\n" + SecondPassword + "\r\n" + ThirdPassword + "\r\n");

            using (this.LockStoreFile("v3\\p"))
            {
                this.AssertFileInUse("Import-CompromisedPasswords -Filename $args[0]", this.passwordFile);
            }

            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", Password), "The existing entry was lost by the failed import");

            // Retry in the same session, without opening the store again.
            Invoke("Import-CompromisedPasswords -Filename $args[0]", this.passwordFile);

            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", Password));
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", SecondPassword));
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", ThirdPassword));
            Assert.AreEqual(0, Directory.EnumerateFiles(Path.Combine(this.storePath, "v3\\p")).Count(t => !t.EndsWith(".db", StringComparison.OrdinalIgnoreCase)), "Temporary files were left in the store");
        }

        [TestMethod]
        public void UncStoreReportsLockedStoreFile()
        {
            this.UseUncStore();
            Invoke("Add-BannedWord -Value $args[0]", Word);

            using (this.LockStoreFile("v3\\w"))
            {
                this.AssertFileInUse("Add-BannedWord -Value $args[0]", Word);
            }

            this.OpenStore();

            using (this.LockStoreFile("v3\\w"))
            {
                this.AssertFileInUse("Import-BannedWords -Filename $args[0]", this.wordFile);
            }
        }

        [TestMethod]
        public void UncStoreReportsAccessDenied()
        {
            this.UseUncStore();
            this.SetWriteDenied(true);

            this.AssertAccessDenied("Add-CompromisedPassword -Value $args[0]", Password);
            this.AssertAccessDenied("Import-CompromisedPasswords -Filename $args[0]", this.passwordFile);
        }

        [TestMethod]
        public void SyncHashesFromHibpSucceedsWhenTheStoreIsWritable()
        {
            UseHibpResponses("first");

            Invoke("Sync-HashesFromHibp -RangeStart 0 -RangeEnd 0 -Threads 1");

            Assert.AreEqual(1, Directory.EnumerateFiles(Path.Combine(this.storePath, "v3\\p"), "*.db").Count());
        }

        [TestMethod]
        public void SyncHashesFromHibpReportsLockedStoreFile()
        {
            UseHibpResponses("first");
            Invoke("Sync-HashesFromHibp -RangeStart 0 -RangeEnd 0 -Threads 1");

            UseHibpResponses("second");

            using (this.LockStoreFile("v3\\p"))
            {
                this.AssertFileInUse("Sync-HashesFromHibp -RangeStart 0 -RangeEnd 0 -Threads 1");
            }
        }

        [TestMethod]
        public void SyncHashesFromHibpReportsAccessDenied()
        {
            UseHibpResponses("first");
            this.SetWriteDenied(true);

            this.AssertAccessDenied("Sync-HashesFromHibp -RangeStart 0 -RangeEnd 0 -Threads 1");
        }

        [TestMethod]
        public void LockedImportSourceFileIsNotReportedAsAStoreError()
        {
            using (new FileStream(this.passwordFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                ErrorRecord error = InvokeExpectingError("Import-CompromisedPasswords -Filename $args[0]", this.passwordFile);

                Assert.IsInstanceOfType(error.Exception, typeof(IOException));
                StringAssert.Contains(error.Exception.Message, this.passwordFile);
                Assert.IsFalse(error.FullyQualifiedErrorId.StartsWith("Store", StringComparison.Ordinal), error.FullyQualifiedErrorId);
                Assert.IsNull(error.ErrorDetails);
            }
        }

        [TestMethod]
        public void LockedImportSourceFileInsideTheStoreIsNotReportedAsAStoreError()
        {
            const string hash = "b334aa6dd26d7f2969d1dcf507759bac";
            string textFile = Path.Combine(this.storePath, "incoming.txt");
            string hashFile = Path.Combine(this.storePath, "incoming-hashes.txt");
            File.WriteAllText(textFile, Password + "\r\n");
            File.WriteAllText(hashFile, hash + "\r\n");

            var imports = new[]
            {
                new { Script = "Import-CompromisedPasswords -Filename $args[0]", File = textFile },
                new { Script = "Import-BannedWords -Filename $args[0]", File = textFile },
                new { Script = "Import-CompromisedPasswordHashes -Filename $args[0]", File = hashFile },
                new { Script = "Import-BannedWordHashes -Filename $args[0]", File = hashFile },
            };

            foreach (var import in imports)
            {
                using (new FileStream(import.File, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    ErrorRecord error = InvokeExpectingError(import.Script, import.File);

                    Assert.IsInstanceOfType(error.Exception, typeof(IOException), import.Script);
                    StringAssert.Contains(error.Exception.Message, import.File);
                    Assert.IsFalse(error.FullyQualifiedErrorId.StartsWith("Store", StringComparison.Ordinal), import.Script + ": " + error.FullyQualifiedErrorId);
                    Assert.IsNull(error.ErrorDetails, import.Script);
                }
            }

            // With the same layout, a locked store file is still reported as a store error.
            Invoke("Import-CompromisedPasswords -Filename $args[0]", textFile);
            this.OpenStore();

            using (this.LockStoreFile("v3\\p"))
            {
                this.AssertFileInUse("Import-CompromisedPasswords -Filename $args[0]", textFile);
            }
        }

        [TestMethod]
        public void MissingImportSourceFileIsReportedAsFileNotFound()
        {
            ErrorRecord error = InvokeExpectingError("Import-CompromisedPasswords -Filename $args[0]", Path.Combine(this.testRoot, "missing.txt"));

            Assert.IsInstanceOfType(error.Exception, typeof(FileNotFoundException));
        }

        private void AssertFileInUse(string script, params object[] arguments)
        {
            ErrorRecord error = InvokeExpectingError(script, arguments);

            Assert.IsInstanceOfType(error.Exception, typeof(IOException));
            StringAssert.StartsWith(error.FullyQualifiedErrorId, "StoreFileInUse,");
            Assert.AreEqual(ErrorCategory.ResourceBusy, error.CategoryInfo.Category);
            Assert.AreEqual(this.storePath, error.TargetObject);
            Assert.IsNotNull(error.ErrorDetails);
            StringAssert.StartsWith(error.ErrorDetails.Message, $"A file in the password store at {this.storePath} is in use by another process. Identify the process using the file and retry after it releases the file. ");
            StringAssert.Contains(error.ErrorDetails.Message, ".db");
        }

        private void AssertAccessDenied(string script, params object[] arguments)
        {
            ErrorRecord error = InvokeExpectingError(script, arguments);

            Assert.IsInstanceOfType(error.Exception, typeof(UnauthorizedAccessException));
            StringAssert.StartsWith(error.FullyQualifiedErrorId, "StoreAccessDenied,");
            Assert.AreEqual(ErrorCategory.PermissionDenied, error.CategoryInfo.Category);
            Assert.AreEqual(this.storePath, error.TargetObject);
            Assert.IsNotNull(error.ErrorDetails);
            StringAssert.StartsWith(error.ErrorDetails.Message, $"Access was denied to the password store at {this.storePath}. Check that your account has permission to modify the store folder and its files, then try again. ");
            StringAssert.Contains(error.ErrorDetails.Message, ".db");
        }

        /// <summary>
        /// Switches the test to the same store folder addressed through the local administrative share.
        /// </summary>
        private void UseUncStore()
        {
            string root = Path.GetPathRoot(this.storePath);
            string uncPath = $"\\\\localhost\\{root[0]}$\\{this.storePath.Substring(root.Length)}";

            bool reachable;

            try
            {
                reachable = Directory.Exists(uncPath);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                reachable = false;
            }

            if (!reachable)
            {
                Assert.Inconclusive($"The store is not reachable through {uncPath} from this account");
            }

            this.storePath = uncPath;
            this.OpenStore();
        }

        /// <summary>
        /// Makes Sync-HashesFromHibp read one hash for each range from a local response instead of the HIBP API.
        /// </summary>
        private static void UseHibpResponses(string version)
        {
            string suffix = version == "first" ? new string('A', 27) : new string('B', 27);

            SyncHashesFromHibp.CreateDownloader = (store, proxy) => new TestHibpDownloader(store, (range, etag) =>
            {
                HttpResponseMessage response = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(suffix + ":1\r\n")
                };

                response.Headers.ETag = new EntityTagHeaderValue($"\"{version}-{range}\"");
                return response;
            });
        }

        private void OpenStore()
        {
            Invoke("Open-Store -Path $args[0]", this.storePath);
        }

        private FileStream LockStoreFile(string subPath)
        {
            string file = Directory.EnumerateFiles(Path.Combine(this.storePath, subPath), "*.db").Single();
            return new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        }

        private void SetWriteDenied(bool denied)
        {
            SecurityIdentifier user = WindowsIdentity.GetCurrent().User;

            foreach (string subPath in new[] { "v3\\w", "v3\\p" })
            {
                DirectoryInfo directory = new DirectoryInfo(Path.Combine(this.storePath, subPath));

                if (!directory.Exists)
                {
                    continue;
                }

                DirectorySecurity security = directory.GetAccessControl();
                FileSystemAccessRule rule = new FileSystemAccessRule(
                    user,
                    FileSystemRights.WriteData | FileSystemRights.AppendData,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Deny);

                if (denied)
                {
                    security.AddAccessRule(rule);
                }
                else
                {
                    security.RemoveAccessRuleAll(rule);
                }

                directory.SetAccessControl(security);
            }
        }

        private static Collection<PSObject> Invoke(string script, params object[] arguments)
        {
            using (System.Management.Automation.PowerShell ps = System.Management.Automation.PowerShell.Create())
            {
                ps.Runspace = runspace;
                ps.AddScript(script);

                foreach (object argument in arguments)
                {
                    ps.AddArgument(argument);
                }

                Collection<PSObject> results = ps.Invoke();

                if (ps.Streams.Error.Count > 0)
                {
                    throw new AssertFailedException("The command wrote an error: " + ps.Streams.Error[0]);
                }

                return results;
            }
        }

        private static bool InvokeBoolean(string script, params object[] arguments)
        {
            return (bool)Invoke(script, arguments).Single().BaseObject;
        }

        private static ErrorRecord InvokeExpectingError(string script, params object[] arguments)
        {
            using (System.Management.Automation.PowerShell ps = System.Management.Automation.PowerShell.Create())
            {
                ps.Runspace = runspace;
                ps.AddScript(script);

                foreach (object argument in arguments)
                {
                    ps.AddArgument(argument);
                }

                try
                {
                    ps.Invoke();
                }
                catch (RuntimeException ex)
                {
                    return ex.ErrorRecord;
                }

                // A cmdlet's terminating error ends the statement, and the script reports it on the error stream.
                if (ps.Streams.Error.Count > 0)
                {
                    return ps.Streams.Error[0];
                }

                Assert.Fail("The command did not stop with an error");
                return null;
            }
        }
    }
}
