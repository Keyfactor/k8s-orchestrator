// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System.Globalization;
using System.Text;

namespace Keyfactor.Extensions.Orchestrator.K8S.Utilities;

/// <summary>
/// Escaping for values written into single-line <c>key=value</c> log records (the "Job inputs" line and the
/// <c>AUDIT</c> lines), so that input from Keyfactor Command or the cluster cannot forge fields, break the line,
/// emit terminal escape sequences, or visually reorder the record.
/// <para>
/// Values that contain nothing special are returned unchanged, so ordinary records look exactly as before.
/// Escapes use <c>\uXXXX</c> (plus <c>\\</c>, <c>\'</c>, <c>\r</c>, <c>\n</c>, <c>\t</c>).
/// </para>
/// </summary>
public static class LogEscaping
{
    /// <summary>
    /// Escapes a value that the caller wraps in single quotes: backslash, single quote, and every Unicode
    /// Control (C0/C1, DEL), Format (bidi overrides, zero-width characters, BOM), line/paragraph separator and
    /// surrogate character.
    /// </summary>
    public static string Escape(string value) => Escape(value, unquoted: false);

    /// <summary>
    /// Escapes a value written without quotes (a key, or an AUDIT field value). In addition to
    /// <see cref="Escape(string)"/>, the field-structure characters '=', ',', '{', '}' and every Unicode space
    /// separator (ASCII space, NBSP, U+2000-200A, U+3000, ...) are escaped, so the value cannot end its own
    /// field and inject a fake <c>key=value</c> pair, even visually. Returns null for null so message templates
    /// keep rendering a missing value the way they always have.
    /// </summary>
    public static string EscapeUnquoted(string value) => value == null ? null : Escape(value, unquoted: true);

    private static string Escape(string value, bool unquoted)
    {
        if (value == null) return "NULL";

        StringBuilder sb = null;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            var replacement = Replacement(c, unquoted);
            if (replacement == null)
            {
                sb?.Append(c);
                continue;
            }

            sb ??= new StringBuilder(value, 0, i, value.Length + 16);
            sb.Append(replacement);
        }

        return sb?.ToString() ?? value;
    }

    private static string Replacement(char c, bool unquoted)
    {
        switch (c)
        {
            case '\\': return "\\\\";
            case '\'': return "\\'";
            case '\r': return "\\r";
            case '\n': return "\\n";
            case '\t': return "\\t";
        }

        if (unquoted && (c == '=' || c == ',' || c == '{' || c == '}' ||
                         char.GetUnicodeCategory(c) == UnicodeCategory.SpaceSeparator))
            return Unicode(c);

        switch (char.GetUnicodeCategory(c))
        {
            case UnicodeCategory.Control:            // C0, DEL, C1 (incl. U+0085, U+009B)
            case UnicodeCategory.Format:             // U+200B-U+200F, U+202A-U+202E, U+2066-U+2069, U+FEFF
            case UnicodeCategory.LineSeparator:      // U+2028
            case UnicodeCategory.ParagraphSeparator: // U+2029
            case UnicodeCategory.Surrogate:          // lone or paired surrogates, escaped unambiguously
                return Unicode(c);
            default:
                return null;
        }
    }

    private static string Unicode(char c) => "\\u" + ((int)c).ToString("x4");
}
