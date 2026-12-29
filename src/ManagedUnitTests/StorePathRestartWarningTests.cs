using Lithnet.ActiveDirectory.PasswordProtection.PowerShell;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace ManagedUnitTests
{
    [TestClass]
    public class StorePathRestartWarningTests
    {
        [DataTestMethod]
        [DataRow(@"C:\store", @"D:\store")]
        [DataRow(@"C:\store", @"C:\store2")]
        [DataRow(@"C:\store", @"C:\store\v3")]
        [DataRow(@"\\server\share\store", @"C:\store")]
        [DataRow(null, @"C:\store")]
        [DataRow("", @"C:\store")]
        public void ChangedPathOnRegisteredFilterNeedsRestart(string previousStorePath, string newStorePath)
        {
            Assert.IsTrue(SetPasswordFilterConfig.StorePathChangeNeedsRestart(false, true, previousStorePath, newStorePath));
        }

        [DataTestMethod]
        [DataRow(@"C:\store", @"C:\store")]
        [DataRow(@"C:\store", @"c:\STORE")]
        [DataRow(@"C:\store", @"C:\store\")]
        [DataRow(@"C:\store\", @"C:\store")]
        [DataRow(@"C:\store/", @"C:\store")]
        [DataRow(@"C:/store", @"C:\store")]
        [DataRow(@"C:\store\v3", @"c:/STORE/v3/")]
        [DataRow(@"D:\", @"d:\")]
        public void UnchangedPathDoesNotNeedRestart(string previousStorePath, string newStorePath)
        {
            Assert.IsFalse(SetPasswordFilterConfig.StorePathChangeNeedsRestart(false, true, previousStorePath, newStorePath));
        }

        [TestMethod]
        public void ChangedPathOnUnregisteredFilterDoesNotNeedRestart()
        {
            Assert.IsFalse(SetPasswordFilterConfig.StorePathChangeNeedsRestart(false, false, @"C:\store", @"D:\store"));
        }

        [DataTestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void ChangedPathUnderGroupPolicyControlDoesNotNeedRestart(bool isFilterRegistered)
        {
            Assert.IsFalse(SetPasswordFilterConfig.StorePathChangeNeedsRestart(true, isFilterRegistered, @"C:\store", @"D:\store"));
        }

    }
}