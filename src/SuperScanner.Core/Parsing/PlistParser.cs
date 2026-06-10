using System.Xml.Linq;

namespace SuperScanner.Core.Parsing;

/// <summary>
/// Pure parser for macOS launchd .plist XML — extracts the program a job launches
/// (the <c>Program</c> key, or the first entry of <c>ProgramArguments</c>).
/// Side-effect-free and unit-testable.
/// </summary>
public static class PlistParser
{
    public static string? ExtractProgram(string xml)
    {
        try
        {
            var doc = XDocument.Parse(xml);
            // The outermost <dict> holds the top-level keys.
            var dict = doc.Descendants("dict").FirstOrDefault();
            if (dict is null) return null;

            var children = dict.Elements().ToList();
            for (int i = 0; i < children.Count - 1; i++)
            {
                if (children[i].Name.LocalName != "key") continue;
                var key = children[i].Value.Trim();
                var value = children[i + 1];

                if (key == "Program" && value.Name.LocalName == "string")
                {
                    var s = value.Value.Trim();
                    return s.Length > 0 ? s : null;
                }
                if (key == "ProgramArguments" && value.Name.LocalName == "array")
                {
                    var first = value.Elements("string").FirstOrDefault()?.Value.Trim();
                    return string.IsNullOrEmpty(first) ? null : first;
                }
            }
            return null;
        }
        catch
        {
            return null;
        }
    }
}
