using System.Threading;

namespace Lithnet.ActiveDirectory.PasswordProtection.PowerShell
{
    /// <summary>
    /// Base class for cmdlets that stage the records of one pipeline in a store batch. PowerShell does
    /// not call EndProcessing when the pipeline stops or a terminating error occurs, but it does dispose
    /// the cmdlet, which abandons a batch that did not complete.
    /// </summary>
    public abstract class StoreBatchCmdlet : PasswordProtectionCmdletBase
    {
        private StoreBatch batch;

        private protected void StartBatch(StoreType storeType)
        {
            this.batch = Global.Store.CreateBatch(storeType);
            this.InvokeStoreOperation(this.batch.Start);
        }

        private protected void CompleteBatch(OperationProgress progress)
        {
            this.batch.Complete(progress, CancellationToken.None);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                this.batch?.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}