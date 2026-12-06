# Live service tests

Run these tests only inside the project's disposable Windows VM. Follow the local ManualIntegration runbook to prepare the guest and its sentinel, then run the following in the guest's elevated PowerShell with the guest checkout path.

~~~powershell
.\tools\manual-integration\Invoke-ManualIntegration.ps1 -RepoPath C:\DnsCryptGUI -ConfirmThrowawayVM
~~~

The harness checks the guest sentinel and passes a process-scoped opt-in to the test child. With both present on Windows, discovery also requires a nonempty Hyper-V guest ID in the guest registry. Ordinary discovery reports live service tests as skipped. Host runs also exclude the category with `Category!=ManualIntegration`.
