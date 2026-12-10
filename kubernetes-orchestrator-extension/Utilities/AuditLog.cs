// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using Keyfactor.Logging;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.Orchestrator.K8S.Utilities;

/// <summary>
/// The single logger every <c>AUDIT</c> record is written to. All audit records share one logger name
/// (<see cref="Category"/>) instead of the name of whichever class emitted them, so one logging rule can keep, route
/// and retain the whole trail independently of the diagnostic log level. Records are written at Information.
/// </summary>
public static class AuditLog
{
    /// <summary>Logger name (category) of every AUDIT record.</summary>
    public const string Category = "Keyfactor.Extensions.Orchestrator.K8S.Audit";

    /// <summary>Creates the audit logger from the host's logger factory.</summary>
    public static ILogger CreateLogger() => LogHandler.GetLogger(Category);
}
