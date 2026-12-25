---
name: authorized-host
description: Use when adding Pug.Authorized to an application or service, i.e. choosing its packages, creating the SQLite database or the PostgreSQL schema, choosing between the PostgreSQL ADO.NET and Dapper providers, registering IApplicationData<IAuthorizedDataStore> and calling AddAuthorized with Options (AdministratorRole, AdministrativeUser, AdministrativeActionGrantees) and an IdentifierGenerator, providing IPrincipalIdentityAccessor and IPrincipalRoleProvider, resolving IAuthorized, mapping the ACL management Web API (AddAuthorizationWebApiHandler, MapAuthorizationApis), connection-string and transaction requirements (Enlist, isolation, RequiresNew), or implementing a custom IAuthorizedDataStore.
---

# Hosting Pug.Authorized

For what the options mean, see `authorized-concepts`. For calling it, see `authorized-api`.

## Packages

| Package | For |
|---|---|
| `Pug.Authorized.Models` | `Noun`, `Permissions`, `AccessControlEntryDefinition`, `AccessControlEntry`, `AccessControlContextEntry`, `AccessControlContextMatchType` (namespace `Pug.Authorized`) |
| `Pug.Authorized.Abstractions` | `IAuthorized`, `DuplicateIdentifierException`. Named `Pug.Authorized.Common` up to 1.1.0 |
| `Pug.Authorized` | `Authorized`, `Options`, `AdministrativeActionGrantees`, `AdministrativeActions`, `SubjectTypes`, `DefaultIdentifierGenerator` |
| `Pug.Authorized.DependencyInjection` | `AddAuthorized` (namespace `Pug.Authorized.DependencyInjection`) |
| `Pug.Authorized.Data.Abstractions` | `IAuthorizedDataStore` (namespace `Pug.Authorized.Data`), for a custom data store. Named `Pug.Authorized.Data.Common` up to 1.1.0 |
| `Pug.Authorized.Data.SqlLite` | SQLite store, on System.Data.SQLite. Namespace **`Pug.Authorize.Data.SqlLite`** (no "d") |
| `Pug.Authorized.Data.PostgreSql.AdoNet` | PostgreSQL store on Npgsql, ADO.NET only |
| `Pug.Authorized.Data.PostgreSql.Dapper` | PostgreSQL store on Npgsql and Dapper |
| `Pug.Authorized.WebApi` | ACL management endpoints (namespace `Pug.Authorized.Rest`) |

`NounQualifier`, `NotAuthorized`, `IPrincipalIdentityAccessor` and `IPrincipalRoleProvider` come from `Pug.Application.Security` (`using Pug.Application.Security;`), and `IApplicationData<T>` from `Pug.Application.Data`. The libraries target `net6.0`, `net8.0` and `net10.0`.

Every `Pug.Authorized.*` package shares its major and minor version. **Reference the same major.minor version of every `Pug.Authorized.*` package, and the latest patch of each**, for example `2.0.*`. The major and minor version names the contract between the packages, so any 2.0.x data store works with any 2.0.x `Pug.Authorized`. A patch is a package's own: a bug fix, or a change no host can observe, raises the patch of the changed package only, so packages of one major.minor can have different patch numbers.

## Choosing a data store

| Store | Choose when |
|---|---|
| SQLite | One process, a local file. Every write takes the database's single write lock, so writes queue. |
| PostgreSQL, ADO.NET | Several processes, or a host that also uses Dapper with its own type handlers, or uses the SQLite store in the same process. |
| PostgreSQL, Dapper | Several processes, and nothing else in the process registers Dapper type handlers for `DateTime`. Dapper's handlers are global to the process: the SQLite provider's `DateTime` handler breaks this provider's timestamp reads. When in doubt, use the ADO.NET one. |

Both PostgreSQL stores use the same table (`authorizations`, unquoted camelCase columns, `jsonb` context, `timestamptz` timestamps) and the same locks, so they can share one database.

### SQLite

```csharp
using System.Data.SQLite;
using Pug.Authorize.Data.SqlLite;

AuthorizationDataStore.Create( "authorizations.sqlite" );   // once: creates the file and the table

services.AddSingleton<IApplicationData<IAuthorizedDataStore>>(
	new AuthorizationDataStore( "data source=authorizations.sqlite", SQLiteFactory.Instance ) );
```

The store always sets `Enlist=false` on the connection string and enlists each session in the ambient transaction itself, beginning a write as `IMMEDIATE` and a read as `DEFERRED`. Do not rely on System.Data.SQLite's own enlistment.

`GetSchemaUpgradeScripts()` returns version 1, which creates the table as `Create` does, and version 2, which converts the text last-update timestamps a 1.1.0 database holds and changes nothing on any other database. A host with its own migration tooling can run them instead of calling `Create`; a host upgrading a 1.1.0 database runs `GetSchemaUpgradeScripts( 1 )` once (`authorized-upgrade`).

### PostgreSQL (11 or later)

```csharp
using Pug.Authorized.Data.PostgreSql.AdoNet;   // or Pug.Authorized.Data.PostgreSql.Dapper

AuthorizationDataStore.CreateSchema( connectionString );   // idempotent: "create table if not exists"

services.AddSingleton<IApplicationData<IAuthorizedDataStore>>( new AuthorizationDataStore( connectionString ) );
```

- **Never set `Enlist=false`** on the connection string. Each call relies on its connection enlisting in the call's `TransactionScope`; without it, replacing entries is not atomic and the per-scope lock is released at once.
- A second constructor takes a `DbProviderFactory` (for example one that wraps Npgsql).
- Writes to one scope take a transaction-level advisory lock, keyed on the text `pug.authorized.` followed by the scope as a JSON array (for example `pug.authorized.["acme", "DOCUMENT", "report-q1"]`) and hashed with `hashtextextended`. Advisory locks the host takes for itself should not use that prefix. A write waits for the lock up to the command timeout (Npgsql's default is 30 seconds), then fails.

## Registering `Authorized`

The host must register an `IPrincipalIdentityAccessor` (or `ISessionUserIdentityAccessor`) and an `IPrincipalRoleProvider` (or `IUserRoleProvider`). The current principal is who reads and writes entries; the role provider gives each subject's roles.

**The role provider must return every role a subject belongs to, nested membership included.** If a user is in TEAM and TEAM is in DEPARTMENT, `GetPrincipalRolesAsync` for that user must return both TEAM and DEPARTMENT. Pug.Authorized checks each role returned and does not look up the roles of those roles, so a role provider that returns only TEAM makes entries for DEPARTMENT count only for DEPARTMENT's direct members, without any error. The Azure AD role provider (`Pug.Application.Security.AzureADRoleProvider`) already returns every level. If the subject of a check is a group, the role provider is asked for that group's roles, so it should answer for groups too, or return none. The `effectiveRoles` overload of `IsAuthorizedAsync` does not ask the role provider: pass it every role that should count.

```csharp
using Pug.Authorized;
using Pug.Authorized.DependencyInjection;

services.AddAuthorized(
	new Options
	{
		AdministratorRole = "ADMINISTRATORS",   // members are administrators
		AdministrativeUser = "admin",           // this user identifier is an administrator
		AdministrativeActionGrantees = AdministrativeActionGrantees.Administrators
	},
	new DefaultIdentifierGenerator( generatorId: 0 ) );   // unique per writing process, see below
```

`AddAuthorized` registers the `Authorized` class and `IAuthorized`, both resolving to one singleton. Inject `IAuthorized`, except where you need the `effectiveRoles` overload of `IsAuthorizedAsync`, which only the `Authorized` class has. Versions up to 1.1.0 registered only the `Authorized` class.

`Options.ManagementDomain` is obsolete and has no effect; leave it unset.

`Authorized` is a singleton and is built on first resolution, so a bad `Options` throws then, not at `AddAuthorized`. A missing data store, identity accessor or role provider throws at the same point.

`DefaultIdentifierGenerator` gives each new entry an IdGen identifier, which combines a timestamp, a generator id and a sequence number. Identifiers are unique only among generators with different generator ids, so **every process that writes entries to one database needs its own generator id**, from 0 to `DefaultIdentifierGenerator.MaxGenerators - 1` (1023); an id out of range throws `ArgumentOutOfRangeException`. Take it from the host's configuration or its instance number, for example. Two generators with the same id can make the same identifier in the same millisecond: the write that finds it taken throws `DuplicateIdentifierException`, or the database's primary key rejects it, and nothing is stored. The parameterless constructor uses generator id 0, which suits a single writing process. For another scheme, implement `IdentifierGenerator` (`Pug.Authorized`, one method: `string GetNext()`).

## Transactions

Each `IAuthorized` call runs in a new transaction (`RequiresNew`): reads at Repeatable Read, writes at Read Committed, with the default one-minute timeout. Calling `IAuthorized` inside your own `TransactionScope` is safe at any isolation level, but its writes commit on their own and your rollback does not undo them. If a business change and its permission change must succeed or fail together, make the permission change last, or compensate on failure.

## ACL management Web API

```csharp
using Pug.Authorized.Rest;

services.AddAuthorizationWebApiHandler();   // the handler needs IAuthorized, which AddAuthorized registers
app.MapAuthorizationApis( "/authorizations" );   // throws InvalidOperationException if the handler is not registered
```

Every endpoint requires authorization and takes `purpose` as an HTTP header. A request without the header, or with an empty one, uses the blank purpose: ASP.NET Core drops an empty header, so the two cannot be told apart. Each scope has its own routes under the base path:

| Scope | Path |
|---|---|
| one object | `objects/{domain}/{objectType}/{objectIdentifier}` |
| a type in a domain | `objects/{domain}/{objectType}` |
| a whole domain | `objects/{domain}` |
| a type in every domain | `objectTypes/{objectType}` |
| every domain | the base path itself |

Under each: `GET effectivePermission?subjectType=&subjectIdentifier=&action=`, `GET` and `POST accessControlLists`, and `GET` and `POST accessControlLists/subjects/{subjectType}/{subjectIdentifier}`. A `POST` replaces the entries, as `IAuthorized` does.

An access control list travels as an array, one element per subject: `[{ "subject": { "type": "USER", "identifier": "alice" }, "entries": [...] }]` (`SubjectAccessControlEntries` in a response, `SubjectAccessControlEntryDefinitions` in a request). In a request each subject appears at most once and `entries` is required. `NotAuthorized` becomes `403`, and `ArgumentException` (an invalid scope, a repeated subject, missing entries) becomes `400` with the message.

The routes for one object keep their 1.0.0 endpoint names (such as `GetAccessControlListsAsync`); the others add a suffix (`ForObjectTypeInDomain`, `ForDomain`, `ForObjectTypeInEveryDomain`, `ForEveryDomain`).

## Implementing `IAuthorizedDataStore`

Derive the store from `ApplicationData<TSession>` (`Pug.Application.Data`) and implement the session. The interface's XML documentation is the contract; in short:

- **Exact matching.** Every member compares purpose, each scope field, the subject and the action exactly and case-sensitively. A null domain, type or identifier is stored and looked up as `''`. No member widens a scope; `Authorized` does.
- **One entry per action** per subject, scope and purpose: enforce it with a unique constraint, and make a duplicate insert throw.
- **Transactions.** Each call arrives inside an ambient `TransactionScope`, at Repeatable Read for a read and Read Committed for a write. Take part in it, by letting the connection enlist or by enlisting the session yourself, at a level that gives at least those guarantees.
- **`LockObjectAsync(scope)`** must hold a lock on exactly that scope (every purpose and subject) until the transaction ends, so that writes to one scope run one after another. A store whose writes already exclude each other may do nothing.
- Reuse the shared contract tests (`Pug.Authorized.Data.Tests.Common` in the repository: `DataStoreContractTests` and `AuthorizedContractTests`) by deriving a class per test fixture.
