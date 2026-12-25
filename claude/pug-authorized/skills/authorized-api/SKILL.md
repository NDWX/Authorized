---
name: authorized-api
description: Use when application code calls Pug.Authorized's IAuthorized, i.e. checking a permission with IsAuthorizedAsync (subject, action, NounQualifier object, context dictionary, purpose), granting or denying actions with SetAccessControlEntriesAsync or SetAccessControlListsAsync (replacement semantics, kept identifiers, removing entries), granting on a type, a domain, a type in every domain or every domain, attaching context conditions, reading entries with GetAccessControlEntriesAsync or GetAccessControlListsAsync, or handling its exceptions (ArgumentException, ArgumentNullException, NotAuthorized, DuplicateIdentifierException, database errors).
---

# Calling `IAuthorized`

`IAuthorized` (`Pug.Authorized.Abstractions`, namespace `Pug.Authorized`) is the whole API. How a check is resolved and who may read or write entries is in `authorized-concepts`; registering it is in `authorized-host`.

Use the overloads that take a `NounQualifier`. Those that take a `DomainObject` are obsolete.

## Scopes in code

```csharp
using Pug.Application.Security;   // NounQualifier

new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = "report-q1" }   // one object
new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = "" }            // every DOCUMENT in acme
new NounQualifier { Domain = "acme", Type = "", Identifier = "" }                    // everything in acme
new NounQualifier { Domain = "", Type = "DOCUMENT", Identifier = "" }                // every DOCUMENT in every domain
new NounQualifier { Domain = "", Type = "", Identifier = "" }                        // everything in every domain
```

`null` works like `""`. An identifier without a domain or without a type throws `ArgumentException` from every member.

## Checking a permission

```csharp
Permissions permission = await authorized.IsAuthorizedAsync(
	new Noun { Type = SubjectTypes.User, Identifier = "alice" },
	"READ",
	new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = "report-q1" },
	new Dictionary<string, IEnumerable<string>> { ["status"] = new[] { document.Status } },
	"documents" );

if( permission != Permissions.Allowed )
	return Forbid();
```

- The answer is `Allowed` or `Denied`, never `None`.
- Ask about the most specific scope you know: the object, not its type. The check widens to the type, domain and every-domain scopes itself.
- Pass every context key an entry might test. A missing key makes that entry not apply, denials included.
- The check does not authorize the caller: any code holding `IAuthorized` may ask about any subject.

## Granting and denying

`SetAccessControlEntriesAsync(purpose, scope, subject, entries)` **replaces** the subject's entries at exactly that scope and purpose:

```csharp
await authorized.SetAccessControlEntriesAsync(
	"documents",
	new NounQualifier { Domain = "acme", Type = "DOCUMENT", Identifier = "" },
	new Noun { Type = SubjectTypes.Group, Identifier = "editors" },
	new[]
	{
		new AccessControlEntryDefinition { Action = "MODIFY", Permissions = Permissions.Allowed, Context = Array.Empty<AccessControlContextEntry>() },
		new AccessControlEntryDefinition { Action = "DELETE", Permissions = Permissions.Denied, Context = Array.Empty<AccessControlContextEntry>() }
	} );
```

- Entries of the subject at that scope that the list leaves out are removed; an empty list removes them all. Entries at other scopes, and other subjects' entries, are untouched.
- An entry with the same action and permission as an existing one keeps that entry's `Identifier` and `Registration`, and gets a new `LastUpdate`. Any other entry is new.
- Give each action **once**: two definitions with one action violate the one-entry-per-action rule and the write fails with the store's database exception, storing nothing.
- Always set `Context`, to `Array.Empty<AccessControlContextEntry>()` when there are no conditions. Every definition needs an `Action`.
- `SetAccessControlListsAsync(purpose, scope, lists)` does the same for each subject in the dictionary, in one transaction. Subjects not in the dictionary keep their entries.

The current principal must be allowed to manage entries on the scope (`authorized-concepts`); otherwise the call throws `NotAuthorized` and changes nothing. The write commits on its own, even inside your `TransactionScope`.

A grant for a shared service in every tenant, for one type of object:

```csharp
await authorized.SetAccessControlEntriesAsync(
	"scheduling",
	new NounQualifier { Domain = "", Type = "EXECUTION_COORDINATOR", Identifier = "" },
	new Noun { Type = SubjectTypes.User, Identifier = "shared-worker-host" },
	new[] { new AccessControlEntryDefinition { Action = "CLAIM", Permissions = Permissions.Allowed, Context = Array.Empty<AccessControlContextEntry>() } } );
```

A denial in one tenant still wins over it: deny the action at `{ Domain = "tenant-7", Type = "", Identifier = "" }`, or at that type in the tenant.

## Context conditions

```csharp
new AccessControlEntryDefinition
{
	Action = "APPROVE",
	Permissions = Permissions.Allowed,
	Context = new[]
	{
		new AccessControlContextEntry { Key = "status", MatchType = AccessControlContextMatchType.Equals, Values = new[] { "pending" } }
	}
}
```

The match types are in `authorized-concepts`.

## Reading entries

```csharp
IEnumerable<AccessControlEntry> entries =
	await authorized.GetAccessControlEntriesAsync( "documents", scope, subject );   // one subject

IDictionary<Noun, IEnumerable<AccessControlEntry>> lists =
	await authorized.GetAccessControlListsAsync( "documents", scope );             // every subject
```

Both return what is stored at **exactly** that scope, for every action: not the entries of its type, domain or every domain, and not those of the objects under a type. They never return null. Who may read them is set by `Options.AdministrativeActionGrantees`; a refused read throws `NotAuthorized`.

## Exceptions

| Exception | When |
|---|---|
| `ArgumentNullException` | The scope or the subject is null |
| `ArgumentException` | A null or whitespace purpose or action; a scope with an identifier but no domain or no type; a subject without a type or an identifier; a definition without an action |
| `NotAuthorized` (`Pug.Application.Security`) | The current principal may not read or write those entries |
| `DuplicateIdentifierException` | The identifier generator returned an identifier already in use |
| The store's database exception (`DbException`) | Two definitions with one action in one write; a write waited too long for another write to the same scope |

Arguments are validated before anything is read or written, and the exception comes out of the awaited task.
