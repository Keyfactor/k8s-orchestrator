// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using Keyfactor.Extensions.Orchestrator.K8S.Handlers;
using Keyfactor.Extensions.Orchestrator.K8S.Utilities;
using Keyfactor.Logging;
using Keyfactor.Orchestrators.Common.Enums;
using Keyfactor.Orchestrators.Extensions;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.Orchestrator.K8S.Jobs.Base;

/// <summary>
/// Simplified base class for store-type-specific jobs.
/// Provides common infrastructure for Kubernetes client access, handler creation, and job results.
/// Store-type-specific jobs inherit from this to get shared functionality while implementing
/// their own ProcessJob methods.
/// </summary>
public abstract class K8SJobBase : JobBase
{
    /// <summary>
    /// Gets or sets the secret handler for the current store type.
    /// Lazily initialized based on the store configuration.
    /// </summary>
    protected ISecretHandler Handler { get; set; }

    /// <summary>
    /// Creates the operation context from the current job configuration.
    /// Override in subclasses to provide store-type-specific context.
    /// </summary>
    protected virtual ISecretOperationContext CreateOperationContext()
    {
        return new SecretOperationContext
        {
            KubeNamespace = KubeNamespace,
            KubeSecretName = KubeSecretName,
            KubeSecretType = KubeSecretType,
            StorePath = StorePath,
            StorePassword = StorePassword,
            CertificateDataFieldName = CertificateDataFieldName,
            PasswordFieldName = PasswordFieldName,
            PasswordSecretPath = StorePasswordPath,
            PasswordIsK8SSecret = PasswordIsK8SSecret,
            SeparateChain = SeparateChain,
            IncludeCertChain = IncludeCertChain
        };
    }

    /// <summary>
    /// Initializes the handler for inventory operations.
    /// </summary>
    protected void InitializeHandler(InventoryJobConfiguration config)
    {
        InitializeHandlerCore();
    }

    /// <summary>
    /// Initializes the handler for management operations.
    /// </summary>
    protected void InitializeHandler(ManagementJobConfiguration config)
    {
        InitializeHandlerCore();
    }

    /// <summary>
    /// Initializes the handler for discovery operations.
    /// </summary>
    protected void InitializeHandler(DiscoveryJobConfiguration config)
    {
        Logger ??= LogHandler.GetClassLogger(GetType());
        Logger.LogDebug("Creating handler for discovery");

        // For discovery, we may not have full store context yet
        var context = new SecretOperationContext
        {
            KubeNamespace = KubeNamespace ?? "",
            KubeSecretName = KubeSecretName ?? "",
            KubeSecretType = KubeSecretType ?? "secret"
        };

        Handler = SecretHandlerFactory.Create(KubeSecretType ?? "secret", KubeClient, Logger, context);
        Logger.LogDebug("Handler created: {HandlerType}", Handler?.GetType().Name ?? "null");
    }

    /// <summary>
    /// Shared handler initialization for inventory and management operations.
    /// </summary>
    private void InitializeHandlerCore()
    {
        Logger ??= LogHandler.GetClassLogger(GetType());
        Logger.LogDebug("Creating handler for store type: {StoreType}", KubeSecretType);

        var context = CreateOperationContext();
        Handler = SecretHandlerFactory.Create(KubeSecretType, KubeClient, Logger, context);

        Logger.LogDebug("Handler created: {HandlerType}", Handler?.GetType().Name ?? "null");
    }

    /// <summary>
    /// Writes the structured <c>AUDIT store_access</c> record. Values from Command or the cluster
    /// (Capability, StorePath, Namespace, SecretName) are written unquoted, so they are escaped with
    /// <see cref="LogEscaping.EscapeUnquoted(string)"/>: an ordinary value is unchanged, but one containing
    /// spaces, '=', control, bidi or zero-width characters cannot forge fields in the record. Written to the
    /// dedicated audit logger (<see cref="AuditLog.Category"/>), like every other AUDIT record.
    /// </summary>
    /// <param name="outcome">STARTED, COMPLETED, WARNING or FAILED (see <see cref="AuditOutcome"/>).</param>
    /// <param name="jobHistoryId">Command job history ID, for correlation.</param>
    protected void LogStoreAccessAudit(string outcome, long jobHistoryId)
    {
        AuditLogger.LogInformation(
            "AUDIT store_access: JobType={JobType} Capability={Capability} StorePath={StorePath} " +
            "Namespace={Namespace} SecretName={SecretName} JobHistoryId={JobHistoryId} Outcome={Outcome}",
            GetType().Name,
            LogEscaping.EscapeUnquoted(Capability),
            LogEscaping.EscapeUnquoted(StorePath),
            LogEscaping.EscapeUnquoted(KubeNamespace),
            LogEscaping.EscapeUnquoted(KubeSecretName),
            jobHistoryId,
            outcome);
    }

    /// <summary>
    /// Maps a job result to the outcome written in the <c>AUDIT store_access</c> record, so the record matches
    /// the result reported to Command.
    /// </summary>
    protected static string AuditOutcome(JobResult result) => result?.Result switch
    {
        OrchestratorJobStatusJobResult.Success => "COMPLETED",
        OrchestratorJobStatusJobResult.Warning => "WARNING",
        OrchestratorJobStatusJobResult.Failure => "FAILED",
        _ => "UNKNOWN"
    };

    /// <summary>
    /// Creates a success job result.
    /// </summary>
    protected static JobResult SuccessJob(long jobHistoryId, string message = null)
    {
        return new JobResult
        {
            Result = OrchestratorJobStatusJobResult.Success,
            JobHistoryId = jobHistoryId,
            FailureMessage = message
        };
    }

    /// <summary>
    /// Creates a failure job result.
    /// </summary>
    protected JobResult FailJob(string message, long jobHistoryId)
    {
        Logger?.LogError("Job failed: {Message}", message);
        return new JobResult
        {
            Result = OrchestratorJobStatusJobResult.Failure,
            JobHistoryId = jobHistoryId,
            FailureMessage = message
        };
    }

    /// <summary>
    /// Creates a failure job result from an exception.
    /// </summary>
    protected JobResult FailJob(Exception ex, long jobHistoryId)
    {
        Logger?.LogError(ex, "Job failed with exception: {Message}", ex.Message);
        return new JobResult
        {
            Result = OrchestratorJobStatusJobResult.Failure,
            JobHistoryId = jobHistoryId,
            FailureMessage = ex.Message
        };
    }
}

/// <summary>
/// Simple implementation of ISecretOperationContext for handler initialization.
/// </summary>
internal class SecretOperationContext : ISecretOperationContext
{
    public string KubeNamespace { get; set; } = "";
    public string KubeSecretName { get; set; } = "";
    public string KubeSecretType { get; set; } = "";
    public string StorePath { get; set; } = "";
    public string StorePassword { get; set; }
    public string CertificateDataFieldName { get; set; }
    public string PasswordFieldName { get; set; }
    public string PasswordSecretPath { get; set; }
    public bool PasswordIsK8SSecret { get; set; }
    public bool SeparateChain { get; set; }
    public bool IncludeCertChain { get; set; } = true;
}
