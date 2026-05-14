---
name: csharp-dotnet-security-review
description: >
  Review C#/.NET source code for security vulnerabilities including BinaryFormatter
  deserialization, Process.Start command injection, SqlCommand string concatenation,
  XmlSerializer XXE, ViewState tampering, Razor @Html.Raw XSS, and LDAP injection
  via DirectorySearcher.
  Use when reviewing C#/.NET source code for security vulnerabilities.
---

# C#/.NET Security Review

## Purpose

Systematically identify security vulnerabilities in C# and .NET codebases by examining
deserialization patterns, process execution, database query construction, XML processing,
ASP.NET ViewState handling, Razor view rendering, and LDAP query construction. Covers
.NET Framework, .NET Core, and .NET 5+ applications.

## Prerequisites

- Access to the target C#/.NET source code and project files (.csproj, .sln)
- Familiarity with .NET class library security-sensitive types
- Understanding of ASP.NET MVC/Razor Pages/Blazor pipeline
- Knowledge of NuGet dependencies and their versions
- Awareness of .NET version differences (Framework 4.x vs Core vs .NET 6/7/8)

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all entry points: controller actions, Razor pages, API endpoints, SignalR hubs
2. Map data flow from `[FromBody]`, `[FromQuery]`, `[FromRoute]`, `[FromForm]` to processing logic
3. Review `.csproj` files and NuGet packages for known vulnerable dependencies
4. Check `web.config` / `appsettings.json` for security settings and exposed secrets
5. Note the .NET version — Framework vs Core/5+ have different security defaults
6. Review middleware pipeline ordering in `Startup.cs` / `Program.cs`
7. Check for `[AllowAnonymous]` attributes on sensitive endpoints

### Phase 2: BinaryFormatter Deserialization

BinaryFormatter is considered dangerous by Microsoft and marked obsolete in .NET 5+.

**Vulnerable: BinaryFormatter with untrusted data**
```csharp
// VULNERABLE — BinaryFormatter deserialization of untrusted input
BinaryFormatter formatter = new BinaryFormatter();
object obj = formatter.Deserialize(request.Body); // RCE via gadget chain

// VULNERABLE — NetDataContractSerializer
NetDataContractSerializer serializer = new NetDataContractSerializer();
object obj = serializer.ReadObject(stream); // type info from attacker

// VULNERABLE — SoapFormatter
SoapFormatter formatter = new SoapFormatter();
object obj = formatter.Deserialize(stream);

// VULNERABLE — ObjectStateFormatter (used in ViewState)
ObjectStateFormatter formatter = new ObjectStateFormatter();
object obj = formatter.Deserialize(viewStateString); // if MAC disabled

// VULNERABLE — LosFormatter
LosFormatter formatter = new LosFormatter();
object obj = formatter.Deserialize(input);
```

**Secure alternatives:**
```csharp
// SECURE — use System.Text.Json (no type embedding)
var obj = JsonSerializer.Deserialize<MyDTO>(request.Body);

// SECURE — use DataContractSerializer with known types
DataContractSerializer serializer = new DataContractSerializer(
    typeof(MyDTO),
    new Type[] { typeof(AllowedType1), typeof(AllowedType2) }
);

// SECURE — use System.Text.Json with JsonSerializerOptions
var options = new JsonSerializerOptions {
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
};
var dto = JsonSerializer.Deserialize<SafeDTO>(json, options);
```

### Phase 3: Command Injection via Process.Start

**Vulnerable patterns:**
```csharp
// VULNERABLE — shell command with user input
Process.Start("cmd.exe", $"/c ping {userInput}");

// VULNERABLE — ProcessStartInfo with shell execute
var psi = new ProcessStartInfo {
    FileName = "cmd.exe",
    Arguments = $"/c nslookup {domain}",
    UseShellExecute = true
};
Process.Start(psi);

// VULNERABLE — user-controlled executable path
Process.Start(request.Query["tool"], args);
```

**Secure alternatives:**
```csharp
// SECURE — execute binary directly without shell
var psi = new ProcessStartInfo {
    FileName = "ping",
    Arguments = userInput, // still validate!
    UseShellExecute = false,
    RedirectStandardOutput = true,
    CreateNoWindow = true
};

// SECURE — validate input strictly
if (!Regex.IsMatch(hostname, @"^[a-zA-Z0-9.\-]+$")) {
    throw new ArgumentException("Invalid hostname");
}
var psi = new ProcessStartInfo("ping", hostname) {
    UseShellExecute = false
};

// SECURE — use .NET libraries instead of shell commands
var addresses = await Dns.GetHostAddressesAsync(hostname);
```

### Phase 4: SQL Injection via SqlCommand

**Vulnerable patterns:**
```csharp
// VULNERABLE — string concatenation in SQL
string query = "SELECT * FROM Users WHERE Name = '" + username + "'";
SqlCommand cmd = new SqlCommand(query, connection);

// VULNERABLE — string interpolation
string query = $"SELECT * FROM Users WHERE Id = {userId}";
SqlCommand cmd = new SqlCommand(query, connection);

// VULNERABLE — String.Format
string query = String.Format("DELETE FROM Orders WHERE Id = {0}", orderId);

// VULNERABLE — stored procedure with dynamic SQL inside
SqlCommand cmd = new SqlCommand("sp_SearchUsers", connection);
cmd.Parameters.AddWithValue("@search", userInput);
// But sp_SearchUsers internally does: EXEC('SELECT * FROM Users WHERE Name = ''' + @search + '''')
```

**Secure alternatives:**
```csharp
// SECURE — parameterized query
string query = "SELECT * FROM Users WHERE Name = @Name";
SqlCommand cmd = new SqlCommand(query, connection);
cmd.Parameters.AddWithValue("@Name", username);

// SECURE — use Dapper with parameters
var users = connection.Query<User>(
    "SELECT * FROM Users WHERE Name = @Name",
    new { Name = username }
);

// SECURE — Entity Framework LINQ (parameterized by default)
var user = context.Users.Where(u => u.Name == username).FirstOrDefault();

// SECURE — Entity Framework FromSqlInterpolated (parameterizes interpolation)
var users = context.Users
    .FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {username}")
    .ToList();
// NOTE: FromSqlRaw does NOT parameterize — avoid with user input
```

### Phase 5: XXE via XmlSerializer and XmlDocument

**Vulnerable patterns:**
```csharp
// VULNERABLE — XmlDocument with DTD processing enabled (default in .NET Framework)
XmlDocument doc = new XmlDocument();
doc.LoadXml(userInput); // XXE in .NET Framework < 4.5.2

// VULNERABLE — XmlTextReader with default settings (.NET Framework)
XmlTextReader reader = new XmlTextReader(stream);
// DtdProcessing.Parse is default in older .NET Framework

// VULNERABLE — XmlSerializer with XmlTextReader (if DTD enabled)
XmlTextReader reader = new XmlTextReader(stream);
XmlSerializer serializer = new XmlSerializer(typeof(MyClass));
var obj = serializer.Deserialize(reader);
```

**Secure alternatives:**
```csharp
// SECURE — XmlDocument with DTD disabled
XmlDocument doc = new XmlDocument();
doc.XmlResolver = null; // prevent external entity resolution
doc.LoadXml(userInput);

// SECURE — XmlReaderSettings to disable DTD
XmlReaderSettings settings = new XmlReaderSettings {
    DtdProcessing = DtdProcessing.Prohibit,
    XmlResolver = null
};
using XmlReader reader = XmlReader.Create(stream, settings);

// SECURE — .NET Core/5+ defaults are safe (DtdProcessing.Prohibit)
// But still explicitly set for defense in depth
```

### Phase 6: Razor @Html.Raw and ViewState Tampering

**Razor XSS patterns:**
```csharp
// VULNERABLE — @Html.Raw outputs unencoded HTML
<div>@Html.Raw(Model.UserComment)</div> // XSS if UserComment contains script

// VULNERABLE — writing to Response directly
@{
    Response.Write(Model.UserInput); // unencoded output
}

// VULNERABLE — JavaScript context without encoding
<script>
    var name = '@Model.UserName'; // XSS via quote escape
    var data = @Html.Raw(Json.Serialize(Model)); // safe for JSON, but check Model contents
</script>

// VULNERABLE — href/src with user input
<a href="@Model.UserUrl">Link</a> // javascript:alert(1) if not validated
```

**Secure alternatives:**
```csharp
// SECURE — Razor auto-encodes by default
<div>@Model.UserComment</div> // HTML-encoded automatically

// SECURE — explicit encoding for JavaScript context
<script>
    var name = @Json.Serialize(Model.UserName); // JSON-encodes the string
</script>

// SECURE — validate URLs before rendering
@if (Uri.TryCreate(Model.UserUrl, UriKind.Absolute, out var uri)
     && (uri.Scheme == "http" || uri.Scheme == "https")) {
    <a href="@Model.UserUrl">Link</a>
}

// SECURE — use AntiXSS library for complex contexts
@Html.Encode(Model.UserInput)
```

**ViewState tampering:**
```csharp
// VULNERABLE — ViewState MAC disabled in web.config
// <pages enableViewStateMac="false" /> allows ViewState deserialization attacks

// SECURE — ensure MAC is enabled (default since .NET 4.5.2)
// <pages enableViewStateMac="true" />
// Set machineKey in web.config for web farm scenarios
```

### Phase 7: LDAP Injection via DirectorySearcher

**Vulnerable patterns:**
```csharp
// VULNERABLE — string concatenation in LDAP filter
string filter = $"(&(uid={username})(userPassword={password}))";
DirectorySearcher searcher = new DirectorySearcher(entry);
searcher.Filter = filter; // LDAP injection
// Attacker: username = admin)(&) — bypasses password check

// VULNERABLE — in authentication logic
string filter = "(&(samAccountName=" + username + ")(objectClass=user))";
// Attacker: username = *)(objectClass=* — matches all users
```

**Secure alternatives:**
```csharp
// SECURE — escape LDAP special characters
public static string EscapeLdapFilter(string input) {
    return input
        .Replace("\\", "\\5c")
        .Replace("*", "\\2a")
        .Replace("(", "\\28")
        .Replace(")", "\\29")
        .Replace("\0", "\\00");
}
string filter = $"(&(uid={EscapeLdapFilter(username)})(objectClass=user))";

// SECURE — use parameterized LDAP libraries (System.DirectoryServices.Protocols)
SearchRequest request = new SearchRequest(
    "dc=example,dc=com",
    $"(&(uid={EscapeLdapFilter(username)})(objectClass=user))",
    SearchScope.Subtree
);

// SECURE — use higher-level identity framework
// Use ASP.NET Identity or Azure AD for authentication instead of raw LDAP
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| Deserialization        | `BinaryFormatter.Deserialize()`            | `System.Text.Json`, `DataContractSerializer`|
| Command Injection      | `Process.Start("cmd", "/c " + input)`      | Direct execution, input validation          |
| SQL Injection          | String concatenation in `SqlCommand`       | `Parameters.AddWithValue()`, EF LINQ        |
| XXE                    | `XmlDocument.LoadXml()` default settings   | `XmlResolver = null`, `DtdProcessing.Prohibit`|
| XSS                    | `@Html.Raw(userInput)`                     | Default Razor encoding, `@Json.Serialize`   |
| ViewState              | `enableViewStateMac="false"`               | Ensure MAC enabled, strong machineKey       |
| LDAP Injection         | String concatenation in LDAP filter        | Escape special characters, use Identity     |

## Constraints

- This skill covers static source code analysis only — not runtime testing
- .NET Framework and .NET Core/.NET 5+ have different security defaults — verify target runtime
- BinaryFormatter is obsolete in .NET 5+ but legacy code may still use it
- Entity Framework `FromSqlRaw` does NOT parameterize — only `FromSqlInterpolated` does
- ViewState attacks primarily affect ASP.NET WebForms (not MVC/Razor Pages)
- LDAP injection requires manual escaping — .NET has no built-in parameterized LDAP queries
- Blazor Server and Blazor WebAssembly have different security models — review each separately
- NuGet dependency audit should complement source review (`dotnet list package --vulnerable`)
