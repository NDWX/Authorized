#!/usr/bin/env bash
#
# Usage: tag-package-versions.sh <project file>...
#
# Tags the current commit <PackageId>.<PackageVersion> for each package whose version has no tag yet, and pushes
# the tags. Run it after the packages are published: check-package-versions.sh uses these tags to tell a released
# version from a new one.

set -euo pipefail

for project in "$@"; do
	properties=$( dotnet msbuild "$project" -getProperty:PackageId -getProperty:PackageVersion )
	tag="$( jq -r '.Properties.PackageId' <<< "$properties" ).$( jq -r '.Properties.PackageVersion' <<< "$properties" )"

	if git rev-parse --quiet --verify "refs/tags/$tag" > /dev/null; then
		echo "$tag: already tagged."
	else
		git tag "$tag"
		git push origin "refs/tags/$tag"
		echo "$tag: tagged."
	fi
done
