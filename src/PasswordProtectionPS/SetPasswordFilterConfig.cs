using System;
using System.IO;
using System.Management.Automation;

namespace Lithnet.ActiveDirectory.PasswordProtection.PowerShell
{
    [Cmdlet(VerbsCommon.Set, "PasswordFilterConfig")]
    public class SetPasswordFilterConfig : PasswordFilterConfigCmdletBase
    {
        [Parameter(Mandatory = false, Position = 0)]
        public string StorePath { get; set; }

        [Parameter(Mandatory = false)]
        public SwitchParameter Enabled { get; set; }

        protected override void EndProcessing()
        {
            Settings settings = new Settings();

            if (this.MyInvocation.BoundParameters.ContainsKey(nameof(this.StorePath)))
            {
                string storePath = this.ResolveFileSystemPath(this.StorePath, nameof(this.StorePath));

                if (!Directory.Exists(storePath))
                {
                    throw new DirectoryNotFoundException($"The directory {storePath} does not exist");
                }

                if (settings.IsStorePathPolicyControlled())
                {
                    this.WriteWarning("The password filter enabled store path is currently controlled by a Group Policy setting. The value set will be ignored while the policy is applied.");
                }

                if (StorePathChangeNeedsRestart(settings.IsStorePathPolicyControlled(), settings.IsFilterRegistered, settings.StorePath, storePath))
                {
                    this.WriteWarning("The password filter is registered on this computer. Restart the computer for the running password filter to use the new store path.");
                }

                settings.StorePath = storePath;
            }

            if (this.MyInvocation.BoundParameters.ContainsKey(nameof(this.Enabled)))
            {
                settings.Enabled = this.Enabled;

                if (settings.IsFilterEnabledStatePolicyControlled())
                {
                    this.WriteWarning("The password filter enabled state is currently controlled by a Group Policy setting. The value set will be ignored while the policy is applied.");
                }
            }

            this.WriteSettings();
        }

        // The running password filter reads the store path once, so a changed path is only picked up after a restart.
        // An unset previous path counts as a change, because the filter may still hold a store it opened earlier.
        internal static bool StorePathChangeNeedsRestart(bool isStorePathPolicyControlled, bool isFilterRegistered, string previousStorePath, string newStorePath)
        {
            if (isStorePathPolicyControlled || !isFilterRegistered)
            {
                return false;
            }

            return !string.Equals(NormalizeStorePath(previousStorePath), NormalizeStorePath(newStorePath), StringComparison.OrdinalIgnoreCase);
        }

        private static string NormalizeStorePath(string path)
        {
            return (path ?? string.Empty).Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar).TrimEnd(Path.DirectorySeparatorChar);
        }
    }
}
