from types import SimpleNamespace
import uuid

from app.db.models import DependencyChangeClassification
from app.services.dependency_analysis import compare_dependencies


def component(
    name: str,
    version: str | None,
    purl: str | None,
    *,
    namespace: str = "",
    supplier: str | None = "Acme",
    digest: str | None = "aa",
    component_type: str = "library",
) -> SimpleNamespace:
    if purl is not None and namespace:
        purl = purl.replace("pkg:maven/", f"pkg:maven/{namespace}/")
    return SimpleNamespace(
        id=str(uuid.uuid4()),
        component_key=str(uuid.uuid4()).replace("-", ""),
        bom_ref=f"{name}-{uuid.uuid4()}",
        name=name,
        version=version,
        type=component_type,
        purl=purl,
        supplier=supplier,
        hashes=[{"algorithm": "SHA-256", "value": digest}] if digest else [],
    )


def edge(source: str, target: str) -> SimpleNamespace:
    return SimpleNamespace(source_ref=source, target_ref=target)


def compare(old, new, old_edges=None, new_edges=None, **kwargs):
    return compare_dependencies(
        previous_components=old,
        previous_dependencies=old_edges or [],
        current_components=new,
        current_dependencies=new_edges or [],
        **kwargs,
    )


def test_added_direct_and_transitive_dependencies_are_classified() -> None:
    root_package = component("root", "1.0.0", "pkg:npm/root@1.0.0")
    direct = component("direct", "1.0.0", "pkg:npm/direct@1.0.0")
    transitive = component("transitive", "1.0.0", "pkg:npm/transitive@1.0.0")
    manifest = component(
        "requirements.txt",
        None,
        None,
        supplier=None,
        digest=None,
        component_type="file",
    )
    changes = compare(
        [root_package, manifest],
        [root_package, direct, transitive, manifest],
        [edge("project", manifest.bom_ref), edge(manifest.bom_ref, root_package.bom_ref),
         edge(root_package.bom_ref, transitive.bom_ref)],
        [
            edge("project", manifest.bom_ref),
            edge(manifest.bom_ref, root_package.bom_ref),
            edge(manifest.bom_ref, direct.bom_ref),
            edge(root_package.bom_ref, transitive.bom_ref),
        ],
    )
    added = {change.component_name: change for change in changes}
    assert added["direct"].change_kind == "direct_dependency_added"
    assert added["direct"].classification == DependencyChangeClassification.NEW_DEPENDENCY
    assert added["direct"].new_direct is True
    assert added["transitive"].change_kind == "transitive_dependency_added"
    assert added["transitive"].new_direct is False
    assert added["direct"].anomaly_indicators[0]["code"] == "unexpected_dependency_addition"
    assert "not malware verdicts" in added["direct"].anomaly_indicators[0]["detail"]


def test_dependency_scope_transition_is_recorded() -> None:
    direct = component("direct", "1.0.0", "pkg:npm/direct@1.0.0")
    transitive = component("transitive", "1.0.0", "pkg:npm/transitive@1.0.0")
    changes = compare(
        [direct, transitive],
        [direct, transitive],
        [
            edge("project", direct.bom_ref),
            edge(direct.bom_ref, transitive.bom_ref),
        ],
        [
            edge("project", direct.bom_ref),
            edge("project", transitive.bom_ref),
        ],
    )
    scope_change = next(item for item in changes if item.change_kind == "dependency_scope_changed")
    assert scope_change.old_direct is False
    assert scope_change.new_direct is True


def test_removal_upgrade_and_downgrade_are_distinguished() -> None:
    old_removed = component("removed", "1.0.0", "pkg:npm/removed@1.0.0")
    old_upgrade = component("upgrade", "2.9.0", "pkg:npm/upgrade@2.9.0")
    new_upgrade = component("upgrade", "2.10.0", "pkg:npm/upgrade@2.10.0")
    old_downgrade = component("downgrade", "3.0.0", "pkg:npm/downgrade@3.0.0")
    new_downgrade = component("downgrade", "2.9.0", "pkg:npm/downgrade@2.9.0")
    changes = compare(
        [old_removed, old_upgrade, old_downgrade],
        [new_upgrade, new_downgrade],
    )
    by_name = {change.component_name: change for change in changes}
    assert by_name["removed"].classification == DependencyChangeClassification.NORMAL
    assert by_name["removed"].change_kind == "dependency_removed"
    assert by_name["upgrade"].change_kind == "version_upgrade"
    assert by_name["upgrade"].classification == DependencyChangeClassification.VERSION_CHANGE
    assert by_name["downgrade"].change_kind == "version_downgrade"
    assert [item["code"] for item in by_name["downgrade"].anomaly_indicators] == [
        "version_downgrade"
    ]


def test_ecosystem_identity_and_version_order_avoid_name_false_positives() -> None:
    old = component("Requests", "2.9", "pkg:pypi/Requests@2.9")
    new = component("requests", "2.10", "pkg:pypi/requests@2.10")
    other_ecosystem = component("requests", "1.0.0", "pkg:npm/requests@1.0.0")
    changes = compare([old], [new])
    assert len(changes) == 1
    assert changes[0].change_kind == "version_upgrade"
    assert changes[0].anomaly_indicators == []

    ecosystem_change = compare([old], [other_ecosystem])
    assert {item.change_kind for item in ecosystem_change} == {
        "dependency_removed",
        "direct_dependency_added",
    } or {item.change_kind for item in ecosystem_change} == {
        "dependency_removed",
        "dependency_added",
    }


def test_changed_package_relationships_are_recorded() -> None:
    parent = component("parent", "1.0.0", "pkg:npm/parent@1.0.0")
    old_child = component("old-child", "1.0.0", "pkg:npm/old-child@1.0.0")
    new_child = component("new-child", "1.0.0", "pkg:npm/new-child@1.0.0")
    changes = compare(
        [parent, old_child, new_child],
        [parent, old_child, new_child],
        [edge(parent.bom_ref, old_child.bom_ref)],
        [edge(parent.bom_ref, new_child.bom_ref)],
    )
    relationship_changes = [item for item in changes if item.change_kind.startswith("relationship_")]
    assert {item.change_kind for item in relationship_changes} == {
        "relationship_added",
        "relationship_removed",
    }
    assert all(
        item.classification == DependencyChangeClassification.UNEXPECTED_CHANGE
        for item in relationship_changes
    )


def test_hash_supplier_source_and_identity_changes_are_explainable() -> None:
    old_metadata = component(
        "library",
        "1.0.0",
        "pkg:maven/group/library@1.0.0?registry=https%3A%2F%2Fregistry-a.example",
        namespace="common.group",
        supplier="Old Supplier",
        digest="aa",
    )
    new_metadata = component(
        "library",
        "1.0.0",
        "pkg:maven/group/library@1.0.0?registry=https%3A%2F%2Fregistry-b.example",
        namespace="common.group",
        supplier="New Supplier",
        digest="bb",
    )
    old_identity = component(
        "identity-library",
        "1.0.0",
        "pkg:maven/group/identity-library@1.0.0",
        namespace="old.group",
    )
    new_identity = component(
        "identity-library",
        "1.0.0",
        "pkg:maven/group/identity-library@1.0.0",
        namespace="new.group",
    )
    changes = compare(
        [old_metadata, old_identity],
        [new_metadata, new_identity],
    )
    kinds = {change.change_kind for change in changes}
    assert "identity_changed" in kinds
    assert "supplier_changed" in kinds
    assert "component_hash_changed" in kinds
    assert "source_registry_changed" in kinds
    identity_change = next(item for item in changes if item.change_kind == "identity_changed")
    assert identity_change.classification == DependencyChangeClassification.UNEXPECTED_CHANGE
    assert identity_change.anomaly_indicators[0]["code"] == "package_identity_changed"


def test_missing_or_ambiguous_identifiers_do_not_match_by_name() -> None:
    old = [
        component("common-name", "1", None, supplier=None),
        component("common-name", "1", None, supplier=None),
        component("supplier-changed", "1.0", None, supplier="Supplier A", digest="aa"),
        component(
            "same-purl-name",
            "1.0",
            "pkg:maven/group/same-purl-name@1.0",
            namespace="one.group",
            supplier=None,
            digest=None,
        ),
    ]
    new = [
        component("common-name", "2", None, supplier=None),
        component("supplier-changed", "1.0", None, supplier="Supplier B", digest="bb"),
        component(
            "same-purl-name",
            "2.0",
            "pkg:maven/group/same-purl-name@2.0",
            namespace="two.group",
            supplier=None,
            digest=None,
        ),
    ]
    changes = compare(old, new)
    assert changes
    assert all(
        change.classification == DependencyChangeClassification.INSUFFICIENT_METADATA
        for change in changes
    )


def test_multiple_versions_with_ambiguous_pairing_need_metadata() -> None:
    old = [
        component("package", "1.0.0", "pkg:npm/package@1.0.0"),
        component("package", "2.0.0", "pkg:npm/package@2.0.0"),
    ]
    new = [component("package", "3.0.0", "pkg:npm/package@3.0.0")]
    changes = compare(old, new)
    assert len(changes) == 3
    assert all(
        change.classification == DependencyChangeClassification.INSUFFICIENT_METADATA
        for change in changes
    )


def test_known_malicious_intelligence_is_an_indicator_not_a_malware_finding() -> None:
    package = component("suspect", "1.2.3", "pkg:npm/suspect@1.2.3")
    changes = compare(
        [],
        [package],
        known_malicious_purls={package.purl: "feed-42"},
    )
    intelligence = next(item for item in changes if item.change_kind == "intelligence_match")
    assert intelligence.classification == DependencyChangeClassification.UNEXPECTED_CHANGE
    assert intelligence.anomaly_indicators[0]["code"] == "known_malicious_intelligence_match"
    assert "separate from a confirmed malware finding" in intelligence.anomaly_indicators[0]["detail"]


def test_pypi_prerelease_transition_is_flagged_but_not_called_malicious() -> None:
    old = component("package", "1.0.0", "pkg:pypi/package@1.0.0")
    new = component("package", "1.1.0rc1", "pkg:pypi/package@1.1.0rc1")
    changes = compare([old], [new])
    assert changes[0].change_kind == "version_upgrade"
    assert "new_prerelease_version" in {
        item["code"] for item in changes[0].anomaly_indicators
    }

    old_npm = component("package", "1.0.0", "pkg:npm/package@1.0.0")
    new_npm = component("package", "2.0.0-rc.1", "pkg:npm/package@2.0.0-rc.1")
    npm_changes = compare([old_npm], [new_npm])
    assert "new_prerelease_version" in {
        item["code"] for item in npm_changes[0].anomaly_indicators
    }
