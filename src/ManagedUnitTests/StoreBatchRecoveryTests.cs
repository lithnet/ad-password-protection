using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using Lithnet.ActiveDirectory.PasswordProtection;
using Lithnet.ActiveDirectory.PasswordProtection.PowerShell;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace ManagedUnitTests
{
    /// <summary>
    /// Interrupts batched store updates part-way, through the library and through the cmdlets, and checks
    /// that committed records survive, that the store goes back to writing directly, and that a retry commits.
    /// </summary>
    [TestClass]
    public class StoreBatchRecoveryTests
    {
        private const string CommittedHash = "AAAA0000000000000000000000000001";
        private const string SameRangeHash = "AAAA0000000000000000000000000002";
        private const string SecondRangeHash = "BBBB0000000000000000000000000001";
        private const string ThirdRangeHash = "CCCC0000000000000000000000000001";
        private const string LaterHash = "DDDD0000000000000000000000000001";
        private const string StaleHash = "BBBB00000000000000000000000000FF";

        private const string GuardFileName = "staging.db.lock";

        private const string FirstValue = "Batch-Recovery-Probe-1!";
        private const string SecondValue = "Batch-Recovery-Probe-2!";

        private static Runspace runspace;

        private string testRoot;
        private string storePath;
        private string passwordStorePath;
        private string wordStorePath;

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
            this.testRoot = Path.Combine(Path.GetTempPath(), "lpp-batch-recovery-" + Guid.NewGuid().ToString("N"));
            this.storePath = Path.Combine(this.testRoot, "store");
            this.passwordStorePath = Path.Combine(this.storePath, "v3\\p");
            this.wordStorePath = Path.Combine(this.storePath, "v3\\w");

            Directory.CreateDirectory(this.storePath);
        }

        [TestCleanup]
        public void RemoveStore()
        {
            SyncHashesFromHibp.CreateDownloader = (store, proxy) => new HibpDownloader(store, proxy);

            try
            {
                if (this.testRoot != null && Directory.Exists(this.testRoot))
                {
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
        public void ImportThatFailsPartWayKeepsCommittedRecordsAndRetryCommits()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            string badFile = this.WriteLines("bad.txt", SameRangeHash, SecondRangeHash, "this line is not a hash", ThirdRangeHash);

            Assert.ThrowsException<InvalidDataException>(() => Store.ImportHexHashesFromFile(store, StoreType.Password, badFile, CancellationToken.None, 1));

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash);
            AssertNotInStore(store, SameRangeHash, SecondRangeHash, ThirdRangeHash);

            this.AssertUnbatchedImportCommits(store);

            string goodFile = this.WriteLines("good.txt", SameRangeHash, SecondRangeHash, ThirdRangeHash);
            Store.ImportHexHashesFromFile(store, StoreType.Password, goodFile, CancellationToken.None, 1);

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash, SameRangeHash, SecondRangeHash, ThirdRangeHash, LaterHash);
        }

        [TestMethod]
        public void PlainTextImportThatFailsPartWayKeepsCommittedRecordsAndRetryCommits()
        {
            InterruptingStore store = new InterruptingStore(this.storePath);
            store.AddToStore("committed", StoreType.Word);

            string file = this.WriteLines("words.txt", "alpha", "bravo", "charlie", "delta");

            store.FailOnAdd(3);
            AssertThrows<IOException>(() => Store.ImportPasswordsFromFile(store, StoreType.Word, file, CancellationToken.None, 1));

            Assert.AreEqual(0, CountStagingFiles(this.wordStorePath));
            Assert.IsTrue(store.IsInStore("committed", StoreType.Word));
            Assert.IsFalse(store.IsInStore("alpha", StoreType.Word));

            Store.ImportPasswordsFromFile(store, StoreType.Word, file, CancellationToken.None, 1);

            Assert.AreEqual(0, CountStagingFiles(this.wordStorePath));

            foreach (string word in new[] { "committed", "alpha", "bravo", "charlie", "delta" })
            {
                Assert.IsTrue(store.IsInStore(word, StoreType.Word), word);
            }
        }

        [TestMethod]
        public void CancelledImportKeepsCommittedRecordsAndRetryCommits()
        {
            InterruptingStore store = new InterruptingStore(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            string file = this.WriteLines("hashes.txt", SameRangeHash, SecondRangeHash, ThirdRangeHash);

            using (CancellationTokenSource cancellation = new CancellationTokenSource())
            {
                store.CancelOnAdd(2, cancellation);

                AssertThrows<OperationCanceledException>(() => Store.ImportHexHashesFromFile(store, StoreType.Password, file, cancellation.Token, 1));
            }

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash);
            AssertNotInStore(store, SameRangeHash, SecondRangeHash, ThirdRangeHash);

            this.AssertUnbatchedImportCommits(store);

            Store.ImportHexHashesFromFile(store, StoreType.Password, file, CancellationToken.None, 1);

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash, SameRangeHash, SecondRangeHash, ThirdRangeHash, LaterHash);
        }

        [TestMethod]
        public void ImportAfterFailedConsolidationCommitsToTheStore()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            string file = this.WriteLines("hashes.txt", SameRangeHash, SecondRangeHash);

            using (new FileStream(this.GetStoreFile(CommittedHash), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                AssertThrows<IOException>(() => Store.ImportHexHashesFromFile(store, StoreType.Password, file, CancellationToken.None, 1));
            }

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash);
            AssertNotInStore(store, SameRangeHash);

            // The next import in the same session is small enough to write directly. It reports success,
            // so its hashes must be in the store files the password filter reads.
            this.AssertUnbatchedImportCommits(store);

            Store.ImportHexHashesFromFile(store, StoreType.Password, file, CancellationToken.None, 1);

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash, SameRangeHash, SecondRangeHash, LaterHash);
        }

        [TestMethod]
        public void FailedEndBatchLeavesTheStoreWritingDirectly()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            store.StartBatch(StoreType.Password);
            store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);
            Assert.AreEqual(1, CountStagingFiles(this.passwordStorePath));

            using (new FileStream(this.GetStoreFile(CommittedHash), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                AssertThrows<IOException>(() => store.EndBatch(StoreType.Password, new OperationProgress(), CancellationToken.None));
            }

            this.AssertNoStagingFiles();

            store.AddToStore(SecondRangeHash.HexStringToBytes(), StoreType.Password);

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash, SecondRangeHash);
            AssertNotInStore(store, SameRangeHash);
        }

        [TestMethod]
        public void StagingFilesLeftByAnInterruptedProcessDoNotBlockOrJoinTheNextBatch()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            // A staging file cut off part-way through a record, and a complete staging file from the
            // interrupted batch.
            File.WriteAllBytes(Path.Combine(this.passwordStorePath, "AAAA.db.bin"), new byte[] { 1, 2, 3, 4, 5 });
            File.WriteAllBytes(Path.Combine(this.passwordStorePath, "BBBB.db.bin"), StaleHash.HexStringToBytes().Skip(V3Store.BinaryHashOffset).ToArray());

            string file = this.WriteLines("hashes.txt", SameRangeHash, SecondRangeHash, ThirdRangeHash);
            Store.ImportHexHashesFromFile(store, StoreType.Password, file, CancellationToken.None, 1);

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash, SameRangeHash, SecondRangeHash, ThirdRangeHash);
            AssertNotInStore(store, StaleHash);
        }

        [TestMethod]
        public void StagingFilesLeftByAnInterruptedProcessDoNotAffectDirectWrites()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            File.WriteAllBytes(Path.Combine(this.passwordStorePath, "AAAA.db.bin"), new byte[] { 1, 2, 3, 4, 5 });
            File.WriteAllBytes(Path.Combine(this.passwordStorePath, "AAAA.db.tmp"), new byte[] { 1, 2, 3 });

            store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);

            AssertInStore(store, CommittedHash, SameRangeHash);
            TestHelpers.AssertFileIsExpectedSize(this.GetStoreFile(CommittedHash), 2 * (V3Store.BinaryHashLength - V3Store.BinaryHashOffset));
        }

        [TestMethod]
        public void BatchLeavesTheReplacementFileOfADirectWriterInPlace()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            // A writer updating another range directly has closed its replacement file and has not yet
            // moved it into place.
            string replacementFile = Path.Combine(this.passwordStorePath, "CCCC.db.tmp");
            byte[] replacement = { 1, 2, 3 };
            File.WriteAllBytes(replacementFile, replacement);

            using (StoreBatch batch = store.CreateBatch(StoreType.Password))
            {
                batch.Start();
                store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);
            }

            CollectionAssert.AreEqual(replacement, File.ReadAllBytes(replacementFile));

            using (StoreBatch batch = store.CreateBatch(StoreType.Password))
            {
                batch.Start();
                store.AddToStore(SecondRangeHash.HexStringToBytes(), StoreType.Password);
                batch.Complete(new OperationProgress(), CancellationToken.None);
            }

            CollectionAssert.AreEqual(replacement, File.ReadAllBytes(replacementFile));
            Assert.AreEqual(0, Directory.EnumerateFiles(this.passwordStorePath, "*.db.bin").Count());
            AssertInStore(store, CommittedHash, SecondRangeHash);
            AssertNotInStore(store, SameRangeHash);
        }

        [TestMethod]
        public void BatchThatIsDisposedWithoutCompletingIsDiscarded()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            using (StoreBatch batch = store.CreateBatch(StoreType.Password))
            {
                batch.Start();
                batch.Start();
                Assert.IsTrue(File.Exists(Path.Combine(this.passwordStorePath, GuardFileName)));
                store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);
                Assert.AreEqual(1, CountStagingFiles(this.passwordStorePath));
            }

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash);
            AssertNotInStore(store, SameRangeHash);

            store.AddToStore(SecondRangeHash.HexStringToBytes(), StoreType.Password);
            AssertInStore(store, SecondRangeHash);
        }

        [TestMethod]
        public void NestedBatchIsRejectedAndLeavesTheOpenBatchIntact()
        {
            V3Store store = new V3Store(this.storePath);

            using (StoreBatch outer = store.CreateBatch(StoreType.Password))
            {
                outer.Start();
                store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);

                using (StoreBatch inner = store.CreateBatch(StoreType.Password))
                {
                    Assert.ThrowsException<InvalidOperationException>(() => inner.Start());
                }

                Assert.ThrowsException<InvalidOperationException>(() => store.StartBatch(StoreType.Password));

                // Disposing the rejected batch must not abandon the open one.
                Assert.AreEqual(1, Directory.EnumerateFiles(this.passwordStorePath, "*.db.bin").Count());
                store.AddToStore(SecondRangeHash.HexStringToBytes(), StoreType.Password);

                outer.Complete(new OperationProgress(), CancellationToken.None);
            }

            this.AssertNoStagingFiles();
            AssertInStore(store, SameRangeHash, SecondRangeHash);
        }

        [TestMethod]
        public void SecondWriterCannotStartABatchWhileAnotherWriterHasOneOpen()
        {
            // Two store objects on one folder see each other only through the file system, as two processes do.
            V3Store firstWriter = new V3Store(this.storePath);
            V3Store secondWriter = new V3Store(this.storePath);

            using (StoreBatch first = firstWriter.CreateBatch(StoreType.Password))
            {
                first.Start();
                firstWriter.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);

                using (StoreBatch second = secondWriter.CreateBatch(StoreType.Password))
                {
                    IOException error = Assert.ThrowsException<IOException>(() => second.Start());
                    StringAssert.Contains(error.Message, GuardFileName);
                }

                // The first writer has closed its staging file between appends. It must still be there.
                Assert.AreEqual(1, Directory.EnumerateFiles(this.passwordStorePath, "*.db.bin").Count());

                // The word store is a separate store with its own guard.
                using (StoreBatch words = secondWriter.CreateBatch(StoreType.Word))
                {
                    words.Start();
                }

                first.Complete(new OperationProgress(), CancellationToken.None);
            }

            this.AssertNoStagingFiles();
            AssertInStore(firstWriter, SameRangeHash);

            using (StoreBatch second = secondWriter.CreateBatch(StoreType.Password))
            {
                second.Start();
                secondWriter.AddToStore(SecondRangeHash.HexStringToBytes(), StoreType.Password);
                second.Complete(new OperationProgress(), CancellationToken.None);
            }

            AssertInStore(secondWriter, SameRangeHash, SecondRangeHash);
            Assert.IsFalse(File.Exists(Path.Combine(this.passwordStorePath, GuardFileName)));
        }

        [TestMethod]
        public void SecondWriterCanWriteDirectlyWhileAnotherWriterHasABatchOpen()
        {
            V3Store firstWriter = new V3Store(this.storePath);
            V3Store secondWriter = new V3Store(this.storePath);

            using (StoreBatch first = firstWriter.CreateBatch(StoreType.Password))
            {
                first.Start();
                firstWriter.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);

                secondWriter.AddToStore(SecondRangeHash.HexStringToBytes(), StoreType.Password);
                AssertInStore(secondWriter, SecondRangeHash);

                first.Complete(new OperationProgress(), CancellationToken.None);
            }

            AssertInStore(firstWriter, SameRangeHash, SecondRangeHash);
        }

        [TestMethod]
        public void GuardFileLeftOnDiskDoesNotBlockTheNextBatch()
        {
            V3Store store = new V3Store(this.storePath);
            File.WriteAllBytes(Path.Combine(this.passwordStorePath, GuardFileName), new byte[0]);

            using (StoreBatch batch = store.CreateBatch(StoreType.Password))
            {
                batch.Start();
                store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);
                batch.Complete(new OperationProgress(), CancellationToken.None);
            }

            AssertInStore(store, SameRangeHash);
            Assert.IsFalse(File.Exists(Path.Combine(this.passwordStorePath, GuardFileName)));
        }

        [TestMethod]
        public void BatchCmdletReportsAStoreInUseWhileAnotherWriterHasABatchOpen()
        {
            this.OpenStore();
            V3Store otherWriter = new V3Store(this.storePath);

            using (StoreBatch other = otherWriter.CreateBatch(StoreType.Password))
            {
                other.Start();
                otherWriter.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);

                ErrorRecord error = InvokeExpectingError("Add-CompromisedPassword -Value $args[0]", FirstValue);

                StringAssert.StartsWith(error.FullyQualifiedErrorId, "StoreFileInUse,");
                StringAssert.Contains(error.ErrorDetails.Message, GuardFileName);
                Assert.AreEqual(1, Directory.EnumerateFiles(this.passwordStorePath, "*.db.bin").Count());

                other.Complete(new OperationProgress(), CancellationToken.None);
            }

            AssertInStore(otherWriter, SameRangeHash);

            Invoke("Add-CompromisedPassword -Value $args[0]", FirstValue);
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", FirstValue));
        }

        [TestMethod]
        public void BatchThatCompletesIsCommitted()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            using (StoreBatch batch = store.CreateBatch(StoreType.Password))
            {
                batch.Start();
                store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);
                AssertNotInStore(store, SameRangeHash);

                batch.Complete(new OperationProgress(), CancellationToken.None);
            }

            this.AssertNoStagingFiles();
            AssertInStore(store, CommittedHash, SameRangeHash);
        }

        [TestMethod]
        public void BatchThatWasNeverStartedLeavesStagingFilesAlone()
        {
            V3Store store = new V3Store(this.storePath);
            string leftover = Path.Combine(this.passwordStorePath, "AAAA.db.bin");
            File.WriteAllBytes(leftover, new byte[] { 1, 2, 3, 4, 5 });

            using (StoreBatch batch = store.CreateBatch(StoreType.Password))
            {
                batch.Complete(new OperationProgress(), CancellationToken.None);
            }

            Assert.IsTrue(File.Exists(leftover));
        }

        [DataTestMethod]
        [DataRow("Add-CompromisedPassword")]
        [DataRow("Remove-CompromisedPassword")]
        public void SyncAfterAPasswordCmdletFailsPartWayWritesToTheStore(string cmdlet)
        {
            this.OpenStore();
            Invoke("Add-CompromisedPassword -Value $args[0]", SecondValue);

            ErrorRecord error = InvokeExpectingError("& { $args[0]; throw 'The pipeline was interrupted' } $args[0] | " + cmdlet, FirstValue);
            StringAssert.Contains(error.ToString(), "The pipeline was interrupted");

            this.AssertNoStagingFiles();
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", SecondValue));

            int storeFilesBeforeSync = Directory.EnumerateFiles(this.passwordStorePath, "*.db").Count();

            UseHibpResponses();
            Invoke("Sync-HashesFromHibp -RangeStart 0 -RangeEnd 0 -Threads 1");

            this.AssertNoStagingFiles();
            Assert.AreEqual(storeFilesBeforeSync + 1, Directory.EnumerateFiles(this.passwordStorePath, "*.db").Count());
            TestHelpers.AssertFileIsExpectedSize(Path.Combine(this.passwordStorePath, "0000.db"), 16 * (V3Store.BinaryHashLength - V3Store.BinaryHashOffset));

            Invoke("Add-CompromisedPassword -Value $args[0]", "Batch-Recovery-Probe-3!");
            Assert.IsFalse(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", FirstValue));
        }

        [DataTestMethod]
        [DataRow("Add-BannedWord")]
        [DataRow("Remove-BannedWord")]
        public void ImportAfterAWordCmdletFailsPartWayWritesToTheStore(string cmdlet)
        {
            this.OpenStore();
            Invoke("Add-BannedWord -Value $args[0]", "committed");

            ErrorRecord error = InvokeExpectingError("& { $args[0]; throw 'The pipeline was interrupted' } $args[0] | " + cmdlet, "interrupted");
            StringAssert.Contains(error.ToString(), "The pipeline was interrupted");

            Assert.AreEqual(0, CountStagingFiles(this.wordStorePath));
            Assert.IsTrue(InvokeBoolean("Test-IsBannedWord -Value $args[0]", "committed"));

            string file = this.WriteLines("words.txt", "following");
            Invoke("Import-BannedWords -Filename $args[0]", file);

            Assert.AreEqual(0, CountStagingFiles(this.wordStorePath));
            Assert.IsTrue(InvokeBoolean("Test-IsBannedWord -Value $args[0]", "following"));
            Assert.IsFalse(InvokeBoolean("Test-IsBannedWord -Value $args[0]", "interrupted"));
        }

        [TestMethod]
        public void SyncAfterAStoppedPipelineWritesToTheStore()
        {
            this.OpenStore();

            using (System.Management.Automation.PowerShell ps = System.Management.Automation.PowerShell.Create())
            {
                ps.Runspace = runspace;
                ps.AddScript("& { $args[0]; Start-Sleep -Seconds 120 } $args[0] | Add-CompromisedPassword").AddArgument(FirstValue);

                IAsyncResult running = ps.BeginInvoke();

                // The first record is staged while the pipeline waits for more input.
                DateTime deadline = DateTime.UtcNow.AddSeconds(30);

                while (CountStagingFiles(this.passwordStorePath) == 0)
                {
                    if (DateTime.UtcNow > deadline)
                    {
                        Assert.Fail("The first record was not staged");
                    }

                    Thread.Sleep(50);
                }

                ps.Stop();

                try
                {
                    ps.EndInvoke(running);
                }
                catch (PipelineStoppedException)
                {
                }
            }

            this.AssertNoStagingFiles();

            UseHibpResponses();
            Invoke("Sync-HashesFromHibp -RangeStart 0 -RangeEnd 0 -Threads 1");

            this.AssertNoStagingFiles();
            TestHelpers.AssertFileIsExpectedSize(Path.Combine(this.passwordStorePath, "0000.db"), 16 * (V3Store.BinaryHashLength - V3Store.BinaryHashOffset));

            Invoke("Add-CompromisedPassword -Value $args[0]", SecondValue);
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", SecondValue));
            Assert.IsFalse(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", FirstValue));
        }

        [TestMethod]
        public void SyncAfterACmdletFailsToConsolidateWritesToTheStore()
        {
            this.OpenStore();
            Invoke("Add-CompromisedPassword -Value $args[0]", SecondValue);

            string storeFile = Directory.EnumerateFiles(this.passwordStorePath, "*.db").Single();

            using (new FileStream(storeFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                ErrorRecord error = InvokeExpectingError("Add-CompromisedPassword -Value $args[0]", SecondValue);
                StringAssert.StartsWith(error.FullyQualifiedErrorId, "StoreFileInUse,");
            }

            this.AssertNoStagingFiles();
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", SecondValue));

            UseHibpResponses();
            Invoke("Sync-HashesFromHibp -RangeStart 0 -RangeEnd 0 -Threads 1");

            this.AssertNoStagingFiles();
            TestHelpers.AssertFileIsExpectedSize(Path.Combine(this.passwordStorePath, "0000.db"), 16 * (V3Store.BinaryHashLength - V3Store.BinaryHashOffset));
        }

        [TestMethod]
        public void PipelineThatCompletesCommitsEveryRecord()
        {
            this.OpenStore();

            Invoke("$args | Add-CompromisedPassword", FirstValue, SecondValue);

            this.AssertNoStagingFiles();
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", FirstValue));
            Assert.IsTrue(InvokeBoolean("Test-IsCompromisedPassword -Value $args[0]", SecondValue));
        }

        /// <summary>
        /// Runs an import that is too small to be batched, and checks its hash is in the store file.
        /// </summary>
        private void AssertUnbatchedImportCommits(Store store)
        {
            string file = this.WriteLines("later.txt", LaterHash);
            Store.ImportHexHashesFromFile(store, StoreType.Password, file, CancellationToken.None);

            this.AssertNoStagingFiles();
            AssertInStore(store, LaterHash);
            TestHelpers.AssertFileIsExpectedSize(this.GetStoreFile(LaterHash), V3Store.BinaryHashLength - V3Store.BinaryHashOffset);
        }

        private void AssertNoStagingFiles()
        {
            Assert.AreEqual(0, CountStagingFiles(this.passwordStorePath), "Staging files remain in the password store");
        }

        private static int CountStagingFiles(string path)
        {
            return Directory.EnumerateFiles(path, "*.db.bin").Count() + Directory.EnumerateFiles(path, "*.db.tmp").Count();
        }

        private static void AssertInStore(Store store, params string[] hashes)
        {
            foreach (string hash in hashes)
            {
                Assert.IsTrue(store.IsInStore(hash.HexStringToBytes(), StoreType.Password), $"{hash} is not in the store");
            }
        }

        private static void AssertNotInStore(Store store, params string[] hashes)
        {
            foreach (string hash in hashes)
            {
                Assert.IsFalse(store.IsInStore(hash.HexStringToBytes(), StoreType.Password), $"{hash} is in the store");
            }
        }

        private static void AssertThrows<T>(Action action)
            where T : Exception
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                Exception actual = ex;

                if (ex is AggregateException aggregate)
                {
                    actual = aggregate.Flatten().InnerExceptions.First();
                }

                Assert.IsInstanceOfType(actual, typeof(T));
                return;
            }

            Assert.Fail($"No {typeof(T).Name} was thrown");
        }

        private string GetStoreFile(string hash)
        {
            return Path.Combine(this.passwordStorePath, hash.Substring(0, V3Store.BinaryHashOffset * 2) + ".db");
        }

        private string WriteLines(string name, params string[] lines)
        {
            string file = Path.Combine(this.testRoot, name);
            File.WriteAllLines(file, lines);
            return file;
        }

        private void OpenStore()
        {
            Invoke("Open-Store -Path $args[0]", this.storePath);
        }

        /// <summary>
        /// Makes Sync-HashesFromHibp read one hash for each range from a local response instead of the HIBP API.
        /// </summary>
        private static void UseHibpResponses()
        {
            SyncHashesFromHibp.CreateDownloader = (store, proxy) => new TestHibpDownloader(store, (range, etag) =>
            {
                HttpResponseMessage response = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(new string('A', 27) + ":1\r\n")
                };

                response.Headers.ETag = new EntityTagHeaderValue($"\"{range}\"");
                return response;
            });
        }

        private static void Invoke(string script, params object[] arguments)
        {
            InvokeForResults(script, arguments);
        }

        private static bool InvokeBoolean(string script, params object[] arguments)
        {
            return (bool)InvokeForResults(script, arguments).Single().BaseObject;
        }

        private static List<PSObject> InvokeForResults(string script, params object[] arguments)
        {
            using (System.Management.Automation.PowerShell ps = System.Management.Automation.PowerShell.Create())
            {
                ps.Runspace = runspace;
                ps.AddScript(script);

                foreach (object argument in arguments)
                {
                    ps.AddArgument(argument);
                }

                List<PSObject> results = ps.Invoke().ToList();

                if (ps.Streams.Error.Count > 0)
                {
                    throw new AssertFailedException("The command wrote an error: " + ps.Streams.Error[0]);
                }

                return results;
            }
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

                Assert.Fail("The command did not fail");
                return null;
            }
        }

        /// <summary>
        /// A store that fails or cancels on a chosen write, to interrupt an import after it has staged data.
        /// </summary>
        private sealed class InterruptingStore : V3Store
        {
            private int addsUntilInterrupt = -1;
            private CancellationTokenSource cancellation;

            public InterruptingStore(string path)
                : base(path)
            {
            }

            public void FailOnAdd(int add)
            {
                this.addsUntilInterrupt = add;
                this.cancellation = null;
            }

            public void CancelOnAdd(int add, CancellationTokenSource source)
            {
                this.addsUntilInterrupt = add;
                this.cancellation = source;
            }

            protected override void AddToStore(HashSet<byte[]> hashes, string range, StoreType storeType, OperationProgress progress)
            {
                if (this.addsUntilInterrupt > 0 && Interlocked.Decrement(ref this.addsUntilInterrupt) == 0)
                {
                    if (this.cancellation == null)
                    {
                        throw new IOException("The write was interrupted");
                    }

                    base.AddToStore(hashes, range, storeType, progress);
                    this.cancellation.Cancel();
                    return;
                }

                base.AddToStore(hashes, range, storeType, progress);
            }
        }
    }
}
