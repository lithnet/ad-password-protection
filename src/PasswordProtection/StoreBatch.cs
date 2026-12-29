using System;
using System.Threading;

namespace Lithnet.ActiveDirectory.PasswordProtection
{
    /// <summary>
    /// A batch of additions to one store. Hashes added while the batch is open are staged, and reach
    /// the store when the batch completes. Disposing a batch that was started and did not complete
    /// abandons it: the staged hashes are discarded and the store returns to writing directly.
    /// </summary>
    public sealed class StoreBatch : IDisposable
    {
        private readonly Store store;
        private readonly StoreType storeType;
        private bool started;
        private bool ended;

        internal StoreBatch(Store store, StoreType storeType)
        {
            this.store = store ?? throw new ArgumentNullException(nameof(store));
            this.storeType = storeType;
        }

        public void Start()
        {
            if (this.ended)
            {
                throw new InvalidOperationException("The batch has already ended");
            }

            if (this.started)
            {
                return;
            }

            this.store.StartBatch(this.storeType);
            this.started = true;
        }

        public void Complete(OperationProgress progress, CancellationToken ct)
        {
            if (!this.started || this.ended)
            {
                return;
            }

            this.ended = true;
            this.store.EndBatch(this.storeType, progress, ct);
        }

        public void Dispose()
        {
            if (!this.started || this.ended)
            {
                return;
            }

            this.ended = true;
            this.store.AbortBatch(this.storeType);
        }
    }
}