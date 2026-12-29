using System;
using System.Management.Automation;
using System.Threading;
using System.Threading.Tasks;

namespace Lithnet.ActiveDirectory.PasswordProtection.PowerShell
{
    [Cmdlet(VerbsData.Import, "BannedWordHashes")]
    public class ImportBannedWordHashes : ImportPSCmdlet
    {
        [Parameter(Mandatory = true, Position = 1, ValueFromPipeline = true), ValidateNotNullOrEmpty]
        public string Filename { get; set; }

        [Parameter(Mandatory = false, Position = 2)]
        public bool? Sorted { get; set; }

        [Parameter(Mandatory = false, Position = 3)]
        public int BatchSize { get; set; } = -1;

        protected override void BeginProcessing()
        {
            Global.OpenExistingDefaultOrThrow();
            this.InitializeProgressUpdate($"Importing banned word hashes from {this.Filename}");
            base.BeginProcessing();
        }

        protected override void ProcessRecord()
        {
            // Resolve on the pipeline thread, against the PowerShell location, before the import task starts.
            string filename = this.ResolveFileSystemPath(this.Filename, nameof(this.Filename));

            Task task = Task.Run(() =>
            {
                try
                {
                    bool isSorted = this.Sorted ?? Store.DoesHexHashFileAppearSorted(filename, V3Store.BinaryHashLength);

                    if (isSorted)
                    {
                        Store.ImportHexHashesFromSortedFile(Global.Store, StoreType.Word, filename, this.token.Token, this.Progress);
                    }
                    else
                    {
                        Store.ImportHexHashesFromFile(Global.Store, StoreType.Word, filename, this.token.Token, this.BatchSize, this.Progress);
                    }
                }
                catch (OperationCanceledException)
                {
                }
            }, this.token.Token);

            while (!(task.IsCompleted || task.IsCanceled || task.IsFaulted))
            {
                this.WriteProgressUpdate();
                Thread.Sleep(1000);
            }

            this.ThrowIfStoreOperationFaulted(task, filename);

            this.EndProgressUpdate();
        }
    }
}
