using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Lithnet.ActiveDirectory.PasswordProtection;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace ManagedUnitTests
{
    /// <summary>
    /// Reads range files while they are being read and replaced by others, and checks that no reader blocks
    /// another reader or an update, and that every reader sees either the old file or the new one in full.
    /// </summary>
    [TestClass]
    public class StoreSharedReadTests
    {
        private const string CommittedHash = "AAAA0000000000000000000000000001";
        private const string SameRangeHash = "AAAA0000000000000000000000000002";
        private const string AbsentHash = "AAAA00000000000000000000000000FF";

        private const int StoredHashLength = V3Store.BinaryHashLength - V3Store.BinaryHashOffset;

        private string testRoot;
        private string storePath;
        private string rangeFile;

        [TestInitialize]
        public void CreateStore()
        {
            this.testRoot = Path.Combine(Path.GetTempPath(), "lpp-shared-read-" + Guid.NewGuid().ToString("N"));
            this.storePath = Path.Combine(this.testRoot, "store");
            this.rangeFile = Path.Combine(this.storePath, "v3\\p", "AAAA.db");

            Directory.CreateDirectory(this.storePath);
        }

        [TestCleanup]
        public void RemoveStore()
        {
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
        public void LookupsAndUpdatesSucceedWhileThePasswordFilterHasTheRangeFileOpen()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            using (FileStream filterHandle = OpenAsThePasswordFilterDoes(this.rangeFile))
            {
                Assert.IsTrue(store.IsInStore(CommittedHash.HexStringToBytes(), StoreType.Password));
                Assert.IsFalse(store.IsInStore(AbsentHash.HexStringToBytes(), StoreType.Password));
                Assert.AreEqual(1, store.GetHashes("AAAA", StoreType.Password).Count);

                store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);

                // The handle opened before the update still reads the whole of the file it opened
                Assert.AreEqual(StoredHashLength, filterHandle.Length);
                byte[] old = new byte[StoredHashLength];
                Assert.AreEqual(StoredHashLength, filterHandle.Read(old, 0, old.Length));
                CollectionAssert.AreEqual(CommittedHash.HexStringToBytes().Skip(V3Store.BinaryHashOffset).ToArray(), old);
            }

            // A handle opened after the update reads the whole of the new file
            using (FileStream filterHandle = OpenAsThePasswordFilterDoes(this.rangeFile))
            {
                Assert.AreEqual(2 * StoredHashLength, filterHandle.Length);
            }

            Assert.IsTrue(store.IsInStore(CommittedHash.HexStringToBytes(), StoreType.Password));
            Assert.IsTrue(store.IsInStore(SameRangeHash.HexStringToBytes(), StoreType.Password));
        }

        [TestMethod]
        public void ReadInProgressDoesNotBlockThePasswordFilterOrAnUpdate()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);
            store.AddToStore(SameRangeHash.HexStringToBytes(), StoreType.Password);

            V3Store writer = new V3Store(this.storePath);
            List<byte[]> read = new List<byte[]>();

            using (IEnumerator<byte[]> reader = store.GetHashes(StoreType.Password).GetEnumerator())
            {
                // The range file is now held open by the reader, part-way through
                Assert.IsTrue(reader.MoveNext());
                read.Add(reader.Current);

                using (FileStream filterHandle = OpenAsThePasswordFilterDoes(this.rangeFile))
                {
                    Assert.AreEqual(2 * StoredHashLength, filterHandle.Length);
                }

                Assert.IsTrue(writer.IsInStore(SameRangeHash.HexStringToBytes(), StoreType.Password));
                writer.RemoveFromStore(SameRangeHash.HexStringToBytes(), StoreType.Password);

                // The reader finishes the file it opened, which still holds both records
                while (reader.MoveNext())
                {
                    read.Add(reader.Current);
                }
            }

            Assert.AreEqual(2, read.Count);
            Assert.IsTrue(store.IsInStore(CommittedHash.HexStringToBytes(), StoreType.Password));
            Assert.IsFalse(store.IsInStore(SameRangeHash.HexStringToBytes(), StoreType.Password));
            TestHelpers.AssertFileIsExpectedSize(this.rangeFile, StoredHashLength);
        }

        [TestMethod]
        public void RangeFileHeldWithoutSharingStillBlocksALookup()
        {
            V3Store store = new V3Store(this.storePath);
            store.AddToStore(CommittedHash.HexStringToBytes(), StoreType.Password);

            using (new FileStream(this.rangeFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                try
                {
                    store.IsInStore(CommittedHash.HexStringToBytes(), StoreType.Password);
                    Assert.Fail("The lookup did not fail");
                }
                catch (IOException)
                {
                }
            }
        }

        /// <summary>
        /// Opens a range file with the access and sharing the password filter uses (binarystore.cpp).
        /// </summary>
        private static FileStream OpenAsThePasswordFilterDoes(string file)
        {
            return new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
    }
}