---
name: authorized-upgrade
description: Use when upgrading a host or a custom data store from Pug.Authorized 1.1.0 (or a 0.7.x build) to a later version, or when a host that worked before the upgrade now throws ArgumentException from IAuthorized, gets an obsolete warning for Options.ManagementDomain, grants or denies differently than before, no longer sees a caller's transaction roll back its permission changes, fails to compile against IAuthorizedDataStore, throws InvalidOperationException from MapAuthorizationApis, calls the ACL management Web API, keeps a SQLite database created by 1.1.0, or fails to build with error PUGAUTHORIZED001 because it still references Pug.Authorized.Common or Pug.Authorized.Data.Common.
---

# Upgrading from Pug.Authorized 1.1.0

What changed in behaviour, and what a host has to do. The current behaviour is described in `authorized-concepts`.

The release after 1.1.0 is 2.0.0, and from 2.0.0 every `Pug.Authorized.*` package shares its major and minor version. **To do:** upgrade every `Pug.Authorized.*` package to 2.0.0, including `Pug.Authorized.Models` (from 1.0.0), which has no code changes. Later 2.0.x patches can differ between packages: take the latest of each (`authorized-host`).

## From 2.0.0 to 2.0.1

`Pug.Authorized` 2.0.1 and `Pug.Authorized.WebApi` 2.0.1 fix a regression in 2.0.0, which rejected a blank purpose; the other packages stay at 2.0.0.

- 2.0.0 threw `ArgumentException` (`purpose`) for a null, empty or whitespace purpose. 2.0.1 accepts any purpose again, as 1.1.0 did, and treats a null purpose as `""`.
- The Web API in 2.0.0 answered `400` to a request without a `purpose` header. 2.0.1 uses the blank purpose for it, and for an empty header. **To do:** check that every client sends the header, unless it means the blank purpose.

## Two packages were renamed

| Up to 1.1.0 | From 2.0.0 |
|---|---|
| `Pug.Authorized.Common` | `Pug.Authorized.Abstractions` |
| `Pug.Authorized.Data.Common` | `Pug.Authorized.Data.Abstractions` |

The namespaces did not change (`Pug.Authorized` and `Pug.Authorized.Data`), so no `using` directive changes. `Pug.Authorized.Abstractions` 2.0.0 has no code changes from `Pug.Authorized.Common` 1.1.0; `Pug.Authorized.Data.Abstractions` 2.0.0 has the interface changes described under "Custom `IAuthorizedDataStore` implementations".

The old and new packages hold the same types, so a project must not reference both. The new packages stop such a build with error `PUGAUTHORIZED001`, which names the old package.

**To do:** replace each package reference to an old name with the new name at 2.0.0. If the error remains, another package still brings in the old one, for example a data store built for 1.1.0: run `dotnet nuget why <project> Pug.Authorized.Common` (or `Pug.Authorized.Data.Common`) to find it, then upgrade or remove it.

## Arguments are now validated

1.1.0 checked its arguments and then ignored the result, so invalid calls went through. Now every `IAuthorized` member throws before reading or writing anything:

| Now rejected | With |
|---|---|
| A scope with an identifier but no domain, or no type | `ArgumentException` |
| A null subject, or one without a type or an identifier | `ArgumentNullException` / `ArgumentException` |

A purpose is not validated: any string is a purpose, a blank one included, as in 1.1.0. A null purpose now means the same as `""`; 1.1.0 passed it to the data store, which cannot store a null purpose.

**To do:** give every object a domain and a type. Entries a host stored in 1.1.0 at a scope with an identifier but no domain are never consulted by a check and can no longer be read or replaced through `IAuthorized`. Find and delete them in the database: `objectIdentifier <> '' and (domain = '' or objectType = '')`.

## Permission resolution

| | 1.1.0 | Now |
|---|---|---|
| Domain-wide step | Matched an entry for the action on **any** object or type in the domain, so a grant on one object answered checks on every object in that domain | Matches only entries stored for the whole domain: (domain, `""`, `""`) |
| The type in every domain | Not checked | Checked after the domain steps: (`""`, type, `""`) |
| Every domain | Not checked | Checked last: (`""`, `""`, `""`) |

**To do:** a host that relied on one object's grant answering for its whole domain must grant at the domain scope instead. Review any entries stored with an empty domain: they now apply in every domain.

## Roles

- In 1.1.0, the `effectiveRoles` overload of `IsAuthorizedAsync`, which only the `Authorized` class has, let a grant override a role's denial when the two came from different places: the subject's own grant over a role's denial, or a role passed in over a role from the role provider. It now answers `Denied` whenever the subject or any role is denied, as `IAuthorized.IsAuthorizedAsync` always did. **To do:** a host relying on a user's own grant to override a role's denial through that overload must remove the role's denial or stop passing that role.
- The checks on who may view or manage entries change in one case: an administrator whose own entry allows `VIEW_ACCESS_CONTROL_ENTRIES` or `MANAGE_ACCESS_CONTROL_ENTRIES` but one of whose roles denies it was let through in 1.1.0, and is now refused. Other users were already refused in that case.
- In 1.1.0, the `effectiveRoles` overload added the role provider's roles to the roles passed in, for a user and outside the management domain. It now uses the roles passed in as given and never asks the role provider. **To do:** a host that relied on the role provider's roles counting in that overload must pass them in itself, or call `IAuthorized.IsAuthorizedAsync` instead.
- The `effectiveRoles` overload now has a `NounQualifier` version; the `DomainObject` version is obsolete.
- `Options.ManagementDomain` is obsolete: the `effectiveRoles` overload was its only use. **To do:** stop setting it; it will be removed in a later version.
- `IAuthorized.IsAuthorizedAsync` and the checks on who may view or manage entries ask the role provider for the subject's roles once; 1.1.0 asked twice and evaluated the roles twice.

## Listing entries

`GetAccessControlEntriesAsync` treated a null type or identifier as "any", and returned the subject's entries on every matching object; `GetAccessControlListsAsync` returned nothing for a scope with a null field. Now both return what is stored at exactly the scope given, with null meaning `""`. **To do:** list each object's scope separately.

## Transactions

1.1.0 joined the caller's ambient transaction when there was one, so the caller's rollback undid permission changes; otherwise each call ran in a Serializable transaction. Now each call runs in a transaction of its own (`RequiresNew`): reads at Repeatable Read, writes at Read Committed. **To do:** don't rely on your rollback to undo a permission change; make it last, or compensate.

## Registration

- `AddAuthorized` now registers `IAuthorized` as well as the `Authorized` class, both as one singleton. **To do:** remove a host's own `IAuthorized` registration that forwards to the `Authorized` class; it is now redundant. A registration of a different `IAuthorized` implementation made after `AddAuthorized` still wins, because the container resolves the last registration.
- `MapAuthorizationApis` now throws `InvalidOperationException` when the `WebApiHandler` class is not registered. In 1.1.0 it mapped no routes and gave no error. **To do:** call `AddAuthorizationWebApiHandler` before building the application, or stop calling `MapAuthorizationApis`.

## Identifier generator

`DefaultIdentifierGenerator` has a new constructor that takes the IdGen generator id. In 1.1.0 it always used generator id 0, so two processes writing to one database could create the same entry identifier, and the write that received it failed. The parameterless constructor still uses id 0. **To do:** when several processes write entries to one database, pass each process its own generator id, from 0 to 1023.

## Web API (`Pug.Authorized.WebApi` 1.0.0 to 2.0.0)

- New routes reach every scope, not only one object: `objects/{domain}/{objectType}`, `objects/{domain}`, `objectTypes/{objectType}` and the base path itself (`authorized-host`).
- The access control list endpoints (`GET` and `POST .../accessControlLists`) used a dictionary keyed by subject, which System.Text.Json cannot read or write, so they always failed. They now use an array of `{ subject, entries }`.
- `POST .../accessControlLists/subjects/{subjectType}/{subjectIdentifier}` read the subject from the query string, so a request with the subject only in the path got `400`. It now reads it from the path.
- A refused request now gets `403` and an invalid one `400`; both got `500` before.
- A request without a `purpose` header, or with an empty one, now uses the blank purpose; it got `400` before. ASP.NET Core drops an empty header, so the two cannot be told apart. **To do:** check that every client sends the header, unless it means the blank purpose.
- The `WebApiHandler` methods now take the `HttpRequest` and read the scope from its route values, instead of taking `domain`, `objectType` and `objectIdentifier` parameters. **To do:** only a host that calls those methods directly, rather than through `MapAuthorizationApis`, has to change.

## SQLite store

- The store now forces `Enlist=false` and enlists sessions itself. A write begins `IMMEDIATE`, so writers queue; a read begins `DEFERRED`, so reads no longer wait for the write lock. In 1.1.0, every call outside a caller's transaction ran Serializable, which System.Data.SQLite begins `IMMEDIATE`, reads included.
- 1.1.0 stored the last-update timestamp as text, which reads back as a date in year 0001. New writes store it correctly. Schema version 2 of the store converts the text already stored. **To do:** on a database created by 1.1.0, run the version 2 script once, before or after deploying the new version:

  ```csharp
  AuthorizationDataStore store = new( connectionString, SQLiteFactory.Instance );

  using SQLiteConnection connection = new( connectionString );
  connection.Open();

  foreach( SchemaUpgradeScript script in store.GetSchemaUpgradeScripts( 1 ) )   // the scripts after version 1
  {
      using SQLiteCommand command = new( script.UpgradeScript.Script, connection );
      command.ExecuteNonQuery();
  }
  ```

  The script changes only text values, so running it again, or on a database created by the new version, changes nothing. It has no rollback script: 1.1.0 reads the converted values correctly. Without it, an entry is corrected only the next time its subject's entries at that scope are replaced.

## Custom `IAuthorizedDataStore` implementations

The interface changed, so a store written for 1.1.0 does not compile. It is now in `Pug.Authorized.Data.Abstractions` instead of `Pug.Authorized.Data.Common`; see "Two packages were renamed".

- `GetAccessControlEntriesAsync(purpose, scope, subject)` lists a subject's entries for every action. Permission checks use the new `GetAccessControlEntryDefinitionsForActionAsync(purpose, scope, subject, action)`, which returns the definitions for exactly one action.
- New `LockObjectAsync(scope)`: lock exactly that scope until the transaction ends, or do nothing if your writes already exclude each other.
- Every member must match each scope field exactly and treat a null field as `""`. No member may treat null as a wildcard.

See `authorized-host` for the full contract and the shared contract tests.

## New

PostgreSQL stores: `Pug.Authorized.Data.PostgreSql.AdoNet` and `Pug.Authorized.Data.PostgreSql.Dapper` (`authorized-host`).
