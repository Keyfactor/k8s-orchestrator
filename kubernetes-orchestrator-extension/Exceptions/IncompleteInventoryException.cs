// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;

namespace Keyfactor.Extensions.Orchestrator.K8S.Jobs;

/// <summary>
/// Thrown when part of a store could not be read and what could be read holds no certificates. Submitting the empty
/// result would make Command remove every certificate of the store, so the inventory job fails without submitting.
/// </summary>
public class IncompleteInventoryException : Exception
{
    public IncompleteInventoryException()
    {
    }

    public IncompleteInventoryException(string message)
        : base(message)
    {
    }

    public IncompleteInventoryException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
