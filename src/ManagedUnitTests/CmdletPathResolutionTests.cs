using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using Lithnet.ActiveDirectory.PasswordProtection.PowerShell;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace ManagedUnitTests
{
    /// <summary>
    /// Runs the module cmdlets in a runspace whose PowerShell location differs from the process
    /// working directory. A decoy file with the same relative name sits in the process working
    /// directory, so a cmdlet that resolves against the wrong directory imports the decoy.
    /// </summary>
    [TestClass]
    public class CmdletPathResolutionTests
    {
        private const string KnownPasswordHash = "b334aa6dd26d7f2969d1dcf507759bac";
        private const string DecoyPasswordHash = "7facdc498ed1680c4fd1448319a8c04f";

        private static string testRoot;
        private static string psLocation;
        private static string processDirectory;
        private static string storePath;
        private static string originalProcessDirectory;
        private static Runspace runspace;

        [ClassInitialize]
        public static void Initialize(TestContext context)
        {
            testRoot = Path.Combine(Path.GetTempPath(), "lpp-path-resolution-" + Guid.NewGuid().ToString("N"));
            psLocation = Path.Combine(testRoot, "ps-location");
            processDirectory = Path.Combine(testRoot, "process-directory");
            storePath = Path.Combine(psLocation, "store");

            Directory.CreateDirectory(storePath);
            Directory.CreateDirectory(processDirectory);

            File.WriteAllText(Path.Combine(psLocation, "words.txt"), "tangerine\r\n");
            File.WriteAllText(Path.Combine(processDirectory, "words.txt"), "decoyword\r\n");

            File.WriteAllText(Path.Combine(psLocation, "word-hashes.txt"), KnownPasswordHash + "\r\n");
            File.WriteAllText(Path.Combine(processDirectory, "word-hashes.txt"), DecoyPasswordHash + "\r\n");

            File.WriteAllText(Path.Combine(psLocation, "passwords.txt"), "Relative-Import-Probe-1!\r\n");
            File.WriteAllText(Path.Combine(processDirectory, "passwords.txt"), "Decoy-Import-Probe-1!\r\n");

            File.WriteAllText(Path.Combine(psLocation, "password-hashes.txt"), KnownPasswordHash + "\r\n");
            File.WriteAllText(Path.Combine(processDirectory, "password-hashes.txt"), DecoyPasswordHash + "\r\n");

            // Present only in the process working directory.
            File.WriteAllText(Path.Combine(processDirectory, "only-in-process-directory.txt"), "decoyonly\r\n");

            InitialSessionState state = InitialSessionState.CreateDefault();
            state.ImportPSModule(new[] { typeof(OpenStore).Assembly.Location });
            runspace = RunspaceFactory.CreateRunspace(state);
            runspace.Open();

            Invoke("Set-Location -LiteralPath $args[0]", psLocation);
        }

        // Other test classes read TestData through paths relative to the process working directory,
        // so it is only redirected for the duration of each test in this class.
        [TestInitialize]
        public void RedirectProcessDirectory()
        {
            originalProcessDirectory = Environment.CurrentDirectory;
            Environment.CurrentDirectory = processDirectory;
            Invoke("Open-Store -Path '.\\store'");
        }

        [TestCleanup]
        public void RestoreProcessDirectory()
        {
            Environment.CurrentDirectory = originalProcessDirectory;
        }

        [ClassCleanup]
        public static void Cleanup()
        {
            runspace?.Dispose();

            try
            {
                if (testRoot != null && Directory.Exists(testRoot))
                {
                    Directory.Delete(testRoot, true);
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
        public void ProcessDirectoryDiffersFromPowerShellLocation()
        {
            Assert.AreEqual(processDirectory, Environment.CurrentDirectory, true);
            Assert.AreEqual(psLocation, (string)Invoke("(Get-Location).ProviderPath").Single().BaseObject, true);
        }

        [TestMethod]
        public void OpenStoreResolvesRelativePathAgainstPowerShellLocation()
        {
            PSObject result = Invoke("Open-Store -Path '.\\store'").Single();
            Assert.AreEqual(storePath, (string)result.Properties["StorePath"].Value, true);
            Assert.IsFalse(Directory.Exists(Path.Combine(processDirectory, "store")), "A store was created under the process working directory");
        }

        [TestMethod]
        public void OpenStoreKeepsFullyQualifiedPathUnchanged()
        {
            PSObject result = Invoke("Open-Store -Path $args[0]", storePath).Single();
            Assert.AreEqual(storePath, (string)result.Properties["StorePath"].Value);
        }

        [TestMethod]
        public void OpenStoreResolvesPSDrivePath()
        {
            PSObject result = Invoke("$null = New-PSDrive -Name LppTest -PSProvider FileSystem -Root $args[0]; try { Open-Store -Path 'LppTest:\\store' } finally { Remove-PSDrive -Name LppTest }", psLocation).Single();
            Assert.AreEqual(storePath, (string)result.Properties["StorePath"].Value, true);
        }

        [TestMethod]
        public void OpenStoreRejectsPathsThatAreNotFileSystemLocations()
        {
            AssertInvalidPath("Open-Store -Path 'HKLM:\\Software'");
            AssertInvalidPath("Open-Store -Path 'Env:\\TEMP'");
            AssertInvalidPath("Open-Store -Path '\\\\.\\C:\\store'");
            AssertInvalidPath("Open-Store -Path 'NoSuchDrive:\\store'");
            AssertInvalidPath("Open-Store -Path ' '");

            // The previously opened store remains in place after a rejected path.
            PSObject result = Invoke("Open-Store -Path '.\\store'").Single();
            Assert.AreEqual(storePath, (string)result.Properties["StorePath"].Value, true);
        }

        [TestMethod]
        public void ImportBannedWordsResolvesRelativeFilenameAgainstPowerShellLocation()
        {
            Invoke("Import-BannedWords -Filename '.\\words.txt'");
            Assert.IsTrue(InvokeBool("Test-IsBannedWord -Value 'tangerine'"));
            Assert.IsFalse(InvokeBool("Test-IsBannedWord -Value 'decoyword'"));
        }

        [TestMethod]
        public void ImportBannedWordHashesResolvesRelativeFilenameAgainstPowerShellLocation()
        {
            Invoke("Import-BannedWordHashes -Filename 'word-hashes.txt'");
            Assert.IsTrue(InvokeBool("Test-IsBannedWord -Hash $args[0]", HexToBytes(KnownPasswordHash)));
            Assert.IsFalse(InvokeBool("Test-IsBannedWord -Hash $args[0]", HexToBytes(DecoyPasswordHash)));
        }

        [TestMethod]
        public void ImportCompromisedPasswordsResolvesRelativeFilenameAgainstPowerShellLocation()
        {
            Invoke("Import-CompromisedPasswords -Filename '.\\passwords.txt'");
            Assert.IsTrue(InvokeBool("Test-IsCompromisedPassword -Value 'Relative-Import-Probe-1!'"));
            Assert.IsFalse(InvokeBool("Test-IsCompromisedPassword -Value 'Decoy-Import-Probe-1!'"));
        }

        [TestMethod]
        public void ImportCompromisedPasswordHashesResolvesRelativeFilenameAgainstPowerShellLocation()
        {
            Invoke("Import-CompromisedPasswordHashes -Filename '.\\password-hashes.txt'");
            Assert.IsTrue(InvokeBool("Test-IsCompromisedPassword -Hash $args[0]", HexToBytes(KnownPasswordHash)));
            Assert.IsFalse(InvokeBool("Test-IsCompromisedPassword -Hash $args[0]", HexToBytes(DecoyPasswordHash)));
        }

        [TestMethod]
        public void ImportAcceptsRelativeFilenameFromThePipeline()
        {
            File.WriteAllText(Path.Combine(psLocation, "piped-words.txt"), "pipedword\r\n");
            Invoke("'.\\piped-words.txt' | Import-BannedWords");
            Assert.IsTrue(InvokeBool("Test-IsBannedWord -Value 'pipedword'"));
        }

        [TestMethod]
        public void ImportDoesNotFallBackToTheProcessDirectory()
        {
            RuntimeException ex = Assert.ThrowsException<CmdletInvocationException>(() => Invoke("Import-BannedWords -Filename '.\\only-in-process-directory.txt'"));
            Assert.IsInstanceOfType(ex.InnerException, typeof(FileNotFoundException));
            Assert.AreEqual(Path.Combine(psLocation, "only-in-process-directory.txt"), ((FileNotFoundException)ex.InnerException).FileName, true);
            Assert.IsFalse(InvokeBool("Test-IsBannedWord -Value 'decoyonly'"));
        }

        [TestMethod]
        public void ImportRejectsFilenamesThatAreNotFileSystemLocations()
        {
            AssertInvalidPath("Import-BannedWords -Filename 'HKLM:\\Software'");
            AssertInvalidPath("Import-BannedWordHashes -Filename 'HKLM:\\Software'");
            AssertInvalidPath("Import-CompromisedPasswords -Filename 'HKLM:\\Software'");
            AssertInvalidPath("Import-CompromisedPasswordHashes -Filename 'HKLM:\\Software'");
        }

        private static void AssertInvalidPath(string script)
        {
            try
            {
                Invoke(script);
            }
            catch (RuntimeException ex)
            {
                Assert.AreEqual("InvalidPath", ex.ErrorRecord.FullyQualifiedErrorId.Split(',')[0], script);
                Assert.AreEqual(ErrorCategory.InvalidArgument, ex.ErrorRecord.CategoryInfo.Category, script);
                return;
            }

            Assert.Fail("Expected an InvalidPath error from: " + script);
        }

        private static bool InvokeBool(string script, params object[] args)
        {
            return (bool)Invoke(script, args).Single().BaseObject;
        }

        private static Collection<PSObject> Invoke(string script, params object[] args)
        {
            using (PowerShell ps = PowerShell.Create())
            {
                ps.Runspace = runspace;
                ps.AddScript("$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; & { " + script + " } @args");

                foreach (object arg in args)
                {
                    ps.AddArgument(arg);
                }

                return ps.Invoke();
            }
        }

        private static byte[] HexToBytes(string hex)
        {
            return Enumerable.Range(0, hex.Length / 2).Select(i => Convert.ToByte(hex.Substring(i * 2, 2), 16)).ToArray();
        }
    }
}
