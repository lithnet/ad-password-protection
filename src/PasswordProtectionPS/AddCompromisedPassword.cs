using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Management.Automation;
using System.Security;
using System.Threading;

namespace Lithnet.ActiveDirectory.PasswordProtection.PowerShell
{
    [Cmdlet(VerbsCommon.Add, "CompromisedPassword", DefaultParameterSetName = "String")]
    public class AddCompromisedPassword : StoreBatchCmdlet
    {
        [Parameter(Mandatory = true, Position = 1, ValueFromPipeline = true, ParameterSetName = "String"), ValidateNotNullOrEmpty]
        public string Value { get; set; }

        [Parameter(Mandatory = true, Position = 1, ValueFromPipeline = true, ParameterSetName = "SecureString"), ValidateNotNullOrEmpty]
        public SecureString SecureString { get; set; }

        private OperationProgress progress;

        protected override void BeginProcessing()
        {
            Global.OpenExistingDefaultOrThrow();
            this.progress = new OperationProgress();

            this.StartBatch(StoreType.Password);
            base.BeginProcessing();
        }

        protected override void EndProcessing()
        {
            this.InvokeStoreOperation(() => this.CompleteBatch(this.progress));
            base.EndProcessing();
        }

        protected override void ProcessRecord()
        {
            this.InvokeStoreOperation(() => Global.Store.AddToStore(this.ParameterSetName == "String" ? this.Value : this.SecureString.SecureStringToString(), StoreType.Password));
        }
    }
}
