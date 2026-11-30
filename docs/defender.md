# Defender device containment

Open **Defender containment** from the home menu. **Look up a device by Defender ID** reads one machine record. Copy the exact machine ID from the Defender device page and check the returned DNS name, operating system and onboarding status.

## Connect Microsoft Defender for Endpoint

Omamori supports the public Microsoft cloud. Register an application in your Microsoft Entra tenant and grant admin consent for the WindowsDefenderATP application permissions listed below.

| Permission | Use |
|---|---|
| `Machine.Isolate` | Submit full isolation or release for one managed device |
| `Machine.ReadWrite.All` | Look up the device and read machine-action status |

In Omamori, open **Settings → Configure Defender connection for this session**. Enter the tenant GUID, application (client) GUID and the application's secret value. The secret field is masked. Press **Enter** on that field to apply the credentials. **Esc** discards the draft and keeps the previous connection. Settings shows **Defender credentials: session**. Authentication happens when you confirm a Defender operation.

For environment-based authentication, inject `OMAMORI_MDE_TENANT_ID`, `OMAMORI_MDE_CLIENT_ID` and `OMAMORI_MDE_CLIENT_SECRET` through your secret manager before starting the TUI. A session connection takes precedence. **Forget session Defender credentials** clears that override and restores the environment connection when one is configured. Closing the TUI clears the session. The client uses Microsoft's client-credentials flow and Defender for Endpoint token audience. [Microsoft application setup](https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp)

## Submit and track one action

1. Create or find the owning case under **Incident cases**.
2. In **Defender containment**, select **Isolate one managed device** or **Release one device from isolation**. Enter the case ID, machine ID and reason. Omamori's sanitizer processes the reason before it appears in the preview or leaves the computer.
3. Review the operation, exact device ID, reason, tenant and receipt database. **Ctrl+Y** submits the action. **Esc** leaves the preview. Full isolation affects network connectivity, including VPN configurations that prevent the device from reaching Defender after isolation. [Microsoft isolation API](https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine) · [Microsoft release API](https://learn.microsoft.com/en-us/defender-endpoint/api/unisolate-machine)
4. The case store reserves the device and creates an `act_` receipt before dispatch. Defender receives the sanitized reason and the receipt ID in its comment. Omamori polls briefly and displays the provider's state. Leaving the waiting screen stops local polling. Defender continues an accepted request.
5. Use **Refresh a receipt in Defender** to check again. The case's **Device response timeline** shows its recent actions. **Case action receipts** includes earlier pages. [Machine action status](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machineaction-object)

**Pending** and **InProgress** mean Defender accepted the request and has more work to do. **Succeeded**, **Failed**, **TimeOut** and **Cancelled** come from Defender. **Rejected** records an explicit HTTP refusal. **Unknown** or an old **Submitting** receipt means that Omamori could not verify delivery. Omamori sends each mutation once and retries transient status reads within a bounded wait.

For an unresolved submission, check the device and comment in Defender Action Center for the matching `[Omamori act_…]` marker. Supply the matching action GUID in **Refresh a receipt**. If independent investigation confirms there is no outstanding action to track, **Record manual reconciliation** records your verification and releases the local device reservation. This updates only the receipt. The original action, reason, device and case remain available for review.
