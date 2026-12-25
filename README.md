# Pug.Authorize

Multi-tenant role-based application object authorization framework.

[![Build and test (develop)](https://github.com/NDWX/Authorized/actions/workflows/build-and-test.yaml/badge.svg?branch=develop)](https://github.com/NDWX/Authorized/actions/workflows/build-and-test.yaml?query=branch%3Adevelop) [![Build and test (main)](https://github.com/NDWX/Authorized/actions/workflows/build-and-test.yaml/badge.svg?branch=main)](https://github.com/NDWX/Authorized/actions/workflows/build-and-test.yaml?query=branch%3Amain) [![Publish NuGet packages](https://github.com/NDWX/Authorized/actions/workflows/release.yaml/badge.svg)](https://github.com/NDWX/Authorized/actions/workflows/release.yaml)

[![Lines of Code](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=ncloc)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized) [![Duplicated Lines (%)](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=duplicated_lines_density)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized) [![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=sqale_rating)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized)

[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=vulnerabilities)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized) [![Code Smells](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=code_smells)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized) [![Technical Debt](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=sqale_index)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized) 

[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized)  [![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized) [![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=NDWX_Authorized&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=NDWX_Authorized) 

## The Problem

Role-based access control at the application level often collapses into blunt role checks — either a user has a role or they don't. This breaks down when:

- Different users need different permissions on the same type of resource (e.g. one manager can edit a document another cannot)
- Resources are isolated across tenants and permissions must not leak between them
- A blanket role grant for an object type needs to be overridden with a denial for a specific instance
- Permission rules need to be configured at runtime by administrators rather than hard-coded at deploy time

## Solution

Pug.Authorize is an Access Control List (ACL) framework for .NET that attaches explicit `Allowed` or `Denied` entries to the tuple of *(subject, action, object, domain)*. It resolves authorization at runtime through a layered lookup:

1. Check the permission assigned to the subject for the **specific object** in its domain
2. If none, check the permission for the **object type** in the domain (all instances of that type)
3. If none, check the permission for the **whole domain**
4. If none, check the permission for the **object type in every domain**
5. If none, check the permission for the action in **every domain**
6. Accumulate permissions across all of the subject's roles (logical OR), where any explicit `Denied` overrides all grants

The first scope with a permission decides, so an entry in the object's own domain always overrides an entry for every domain.

Context conditions on individual entries enable attribute-based checks (e.g. "only when the resource is in `pending` state").

## Key Concepts

| Concept | Description |
|---------|-------------|
| **Subject** | A `Noun` (`Type` + `Identifier`) representing a user (`SubjectTypes.User`) or group/role (`SubjectTypes.Group`) |
| **Object** | A `NounQualifier` (`Domain` + `Type` + `Identifier`) identifying the resource being accessed |
| **Action** | A string naming the operation, e.g. `"READ"`, `"MODIFY"`, `"DELETE"` |
| **Permission** | `Permissions.Allowed`, `Permissions.Denied`, or `Permissions.None` |
| **Context** | Optional key/value conditions evaluated against runtime state before an ACE applies |
| **Purpose** | A namespace that scopes ACEs — one data store can serve multiple authorization concerns. Any string is a purpose, a blank one included; `null` means the same as `""` |
| **Domain** | Multi-tenancy scope; objects in different domains are fully isolated. An object belongs to exactly one domain |

## Project Structure

| Package | Purpose |
|---------|---------|
| `Pug.Authorized.Models` | Data types shared by every package: nouns, scopes, access control entries and permissions |
| `Pug.Authorized.Abstractions` | Core abstractions: `IAuthorized` interface and exception types. Named `Pug.Authorized.Common` up to version 1.1.0 |
| `Pug.Authorized` | Framework implementation (`Authorized`, `Options`, `DefaultIdentifierGenerator`) |
| `Pug.Authorized.DependencyInjection` | `IServiceCollection` extension (`AddAuthorized`) for ASP.NET Core / generic host |
| `Pug.Authorized.Data.Abstractions` | `IAuthorizedDataStore` abstraction for the persistence layer. Named `Pug.Authorized.Data.Common` up to version 1.1.0 |
| `Pug.Authorized.Data.SqlLite` | SQLite-backed `AuthorizationDataStore` implementation, for one process and a local file |
| `Pug.Authorized.Data.PostgreSql.AdoNet` | PostgreSQL-backed `AuthorizationDataStore` implementation using ADO.NET, for several processes sharing one database |
| `Pug.Authorized.Data.PostgreSql.Dapper` | The same PostgreSQL store using Dapper, sharing the ADO.NET store's table |
| `Pug.Authorized.WebApi` | ASP.NET Core Minimal API endpoints for ACL management over HTTP |

## Versioning

Every `Pug.Authorized.*` package shares its major and minor version. **Reference the same major.minor version of every package you use, and the latest patch of each**, for example `2.0.*`:

```xml
<PackageReference Include="Pug.Authorized.DependencyInjection" Version="2.0.*" />
<PackageReference Include="Pug.Authorized.Data.PostgreSql.AdoNet" Version="2.0.*" />
```

| Change | New version |
|--------|-------------|
| A bug fix, or a change no host can observe (performance, maintainability), in one package | That package's patch only, for example `Pug.Authorized.Data.SqlLite` 2.0.1; the others keep theirs |
| A schema change a data store works without, for example an index | That store's patch, with an optional upgrade script |
| A new public API in any package | The minor version of every package, for example 2.1.0 |
| A breaking change in any package, or a schema migration a host must run | The major version of every package, for example 3.0.0 |

So any 2.0.x data store works with any 2.0.x `Pug.Authorized`, and a fix to one data store does not make the others publish a release. The shared version is set in `Directory.Build.props`; each package sets its own patch in its project file.

## Usage

### 1. Initialize the data store

Create the SQLite database before first use:

```csharp
AuthorizationDataStore.Create("authorizations.sqlite");
```

A SQLite database created by version 1.1.0 holds its last-update timestamps as text. Run the store's schema version 2 script on it once; it converts them (see `claude/pug-authorized/skills/authorized-upgrade/SKILL.md`).

For PostgreSQL, create the table instead with `Pug.Authorized.Data.PostgreSql.AdoNet.AuthorizationDataStore.CreateSchema(connectionString)` (or the `Pug.Authorized.Data.PostgreSql.Dapper` store's), which does nothing when the table exists. The database itself must already exist.

### 2. Register services

Pug.Authorize requires an `IPrincipalIdentityAccessor` (or `ISessionUserIdentityAccessor`) and an `IPrincipalRoleProvider` (or `IUserRoleProvider`) already registered in the container. Register the data store and call `AddAuthorized`:

```csharp
using Pug.Authorize.Data.SqlLite;
using Pug.Authorized;
using Pug.Authorized.DependencyInjection;
using System.Data.SQLite;

// Register the SQLite data store
builder.Services.AddSingleton<IApplicationData<IAuthorizedDataStore>>(
    new AuthorizationDataStore(
        "data source=authorizations.sqlite",
        SQLiteFactory.Instance
    )
);

// or a PostgreSQL data store:
// builder.Services.AddSingleton<IApplicationData<IAuthorizedDataStore>>(
//     new Pug.Authorized.Data.PostgreSql.AdoNet.AuthorizationDataStore(connectionString));

// Register IAuthorized, and the Authorized class as the same singleton
builder.Services.AddAuthorized(
    new Options
    {
        AdministratorRole  = "ADMINISTRATORS",   // role name that grants admin access
        AdministrativeUser = "admin",            // user identifier that is always an admin
        AdministrativeActionGrantees = AdministrativeActionGrantees.Administrators
    },
    new DefaultIdentifierGenerator(generatorId: 0)
);
```

`DefaultIdentifierGenerator` creates entry identifiers with IdGen, which keeps identifiers unique only among generators with different generator ids. When several processes write entries to one database, give each process its own generator id, from 0 to 1023; two generators with the same id can create the same identifier, and the write that receives it fails. The parameterless constructor uses generator id 0.

`AdministrativeActionGrantees` controls who may read access control entries with `GetAccessControlEntriesAsync` and `GetAccessControlListsAsync`. It does not affect writing them; see [Grant permissions](#3-grant-permissions).

| Value | `GetAccessControlEntriesAsync` | `GetAccessControlListsAsync` |
|-------|--------------------------------|------------------------------|
| `Administrators` (default) | Administrators only | Administrators only |
| `AllowedUsers` | A user allowed `VIEW_ACCESS_CONTROL_ENTRIES` on the object, or an administrator who is not denied it | The same as `GetAccessControlEntriesAsync` |
| `Subject` | Only a user reading their own entries | Nobody |

An administrator is the user named by `AdministrativeUser`, or any user in the role named by `AdministratorRole`. A refused read throws `NotAuthorized`.

### 3. Grant permissions

Use `SetAccessControlListsAsync` to define permissions for multiple subjects at once, or `SetAccessControlEntriesAsync` for a single subject.

The calling user must be allowed `MANAGE_ACCESS_CONTROL_ENTRIES` on the object, or be an administrator who is not denied it. This applies whatever `AdministrativeActionGrantees` is set to. A refused write throws `NotAuthorized`.

```csharp
// IAuthorized injected via DI
await authorized.SetAccessControlListsAsync(
    purpose: "documents",
    @object: new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = "report-q1" },
    accessControlLists: new Dictionary<Noun, IEnumerable<AccessControlEntryDefinition>>
    {
        // Give alice READ on this specific document
        [new Noun { Type = SubjectTypes.User, Identifier = "alice" }] = new[]
        {
            new AccessControlEntryDefinition
            {
                Action      = "READ",
                Permissions = Permissions.Allowed,
                Context     = Array.Empty<AccessControlContextEntry>()
            }
        },
        // Allow the "editors" group to modify any document in the tenant
        [new Noun { Type = SubjectTypes.Group, Identifier = "editors" }] = new[]
        {
            new AccessControlEntryDefinition
            {
                Action      = "MODIFY",
                Permissions = Permissions.Allowed,
                Context     = Array.Empty<AccessControlContextEntry>()
            },
            new AccessControlEntryDefinition
            {
                Action      = "DELETE",
                Permissions = Permissions.Denied,
                Context     = Array.Empty<AccessControlContextEntry>()
            }
        }
    }
);
```

To grant permissions for an entire object **type** rather than a specific instance, set `Identifier` to an empty string:

```csharp
// Applies to all DOCUMENT objects in domain "acme"
new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = string.Empty }
```

Leave out more fields for broader scopes. The fields narrow from the domain, so an identifier always needs a type and a domain; any other combination throws `ArgumentException`:

| Domain | Type | Identifier | Applies to |
|--------|------|------------|------------|
| set | set | set | one object |
| set | set | empty | every object of the type in the domain |
| set | empty | empty | every object in the domain |
| empty | set | empty | every object of the type in **every** domain, including domains created later |
| empty | empty | empty | every object in every domain |

There is no scope for "one object in every domain": two objects with the same identifier in two domains are two different objects.

### 4. Check authorization

```csharp
Permissions result = await authorized.IsAuthorizedAsync(
    subject: new Noun { Type = SubjectTypes.User, Identifier = "alice" },
    action:  "READ",
    @object: new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = "report-q1" },
    context: new Dictionary<string, IEnumerable<string>>(),
    purpose: "documents"
);

if (result == Permissions.Allowed)
{
    // serve the document
}
```

The framework resolves permissions for `alice` directly, then accumulates permissions from any roles/groups `alice` belongs to (via `IPrincipalRoleProvider`). An explicit `Denied` on any entry short-circuits to `Permissions.Denied`. A denial for any role overrides the subject's own grant. The overload of `IsAuthorizedAsync` that takes `effectiveRoles`, which only the `Authorized` class has, follows the same rule, but it uses the roles passed in as given and does not ask the role provider.

### 5. Contextual (attribute-based) permissions

Attach runtime conditions to an ACE. The entry only applies when every condition matches the context passed at check time:

```csharp
// Only allow approval when the document is in "pending" state
new AccessControlEntryDefinition
{
    Action      = "APPROVE",
    Permissions = Permissions.Allowed,
    Context     = new[]
    {
        new AccessControlContextEntry
        {
            Key       = "status",
            MatchType = AccessControlContextMatchType.Equals,
            Values    = new[] { "pending" }
        }
    }
}
```

Pass the runtime state as context when checking:

```csharp
await authorized.IsAuthorizedAsync(
    subject,
    "APPROVE",
    @object,
    context: new Dictionary<string, IEnumerable<string>>
    {
        ["status"] = new[] { document.Status }
    },
    purpose: "documents"
);
```

### 6. Read access control entries

Retrieve all ACEs for an object/subject pair (who may read them is set by `AdministrativeActionGrantees`; see [Register services](#2-register-services)):

```csharp
IEnumerable<AccessControlEntry> entries = await authorized.GetAccessControlEntriesAsync(
    purpose: "documents",
    @object: new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = "report-q1" },
    subject: new Noun { Type = SubjectTypes.User, Identifier = "alice" }
);
```

Or retrieve the full ACL for an object (all subjects):

```csharp
IDictionary<Noun, IEnumerable<AccessControlEntry>> acl = await authorized.GetAccessControlListsAsync(
    purpose: "documents",
    @object: new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = "report-q1" }
);
```

## REST API

Register the `WebApiHandler` class and map the built-in Minimal API endpoints to expose ACL management over HTTP. The `WebApiHandler` class needs `IAuthorized`, so call `AddAuthorized` as shown in [Register services](#2-register-services):

```csharp
// Program.cs
using Pug.Authorized.Rest;

builder.Services.AddAuthorizationWebApiHandler();

var app = builder.Build();
app.MapAuthorizationApis(basePath: "/authorizations");
```

Every endpoint requires authentication and takes `purpose` as an HTTP header. A request without the header, or with an empty one, uses the blank purpose: ASP.NET Core drops an empty header, so the two cannot be told apart. Each scope has its own routes, under these paths below the base path:

| Scope | Path |
|-------|------|
| One object | `/objects/{domain}/{objectType}/{objectIdentifier}` |
| Every object of a type in a domain | `/objects/{domain}/{objectType}` |
| Every object in a domain | `/objects/{domain}` |
| Every object of a type in every domain | `/objectTypes/{objectType}` |
| Every object in every domain | the base path itself |

Under each scope's path, the following endpoints are registered:

| Method | Path under the scope's path | Description |
|--------|-----------------------------|-------------|
| `GET` | `/effectivePermission?subjectType=&subjectIdentifier=&action=` | Check a subject's permission for an action at the scope |
| `GET` | `/accessControlLists` | Retrieve the scope's access control list, for every subject |
| `POST` | `/accessControlLists` | Replace the entries of several subjects at the scope |
| `GET` | `/accessControlLists/subjects/{subjectType}/{subjectIdentifier}` | Retrieve one subject's entries at the scope |
| `POST` | `/accessControlLists/subjects/{subjectType}/{subjectIdentifier}` | Replace one subject's entries at the scope |

For example, `GET /authorizations/objectTypes/DOCUMENT/accessControlLists` returns the entries for documents in every domain.

An access control list is an array with one element per subject, both in a `GET` response and in a `POST` body. In a `POST` body each subject may appear only once, and `entries` is required; an empty array removes the subject's entries at the scope:

```json
[
  {
    "subject": { "type": "USER", "identifier": "alice" },
    "entries": [ { "action": "READ", "permissions": 2, "context": [] } ]
  }
]
```

A request that `IAuthorized` refuses gets `403 Forbidden`, and an invalid request, such as an object identifier with a whitespace object type, gets `400 Bad Request` with the reason.

`MapAuthorizationApis` throws an `InvalidOperationException` when the `WebApiHandler` class is not registered.

## Related

- [Pug.Groups](https://github.com/NDWX/Pug.Groups) — Multi-tenant group membership framework; uses Pug.Authorize to control access to group management operations
