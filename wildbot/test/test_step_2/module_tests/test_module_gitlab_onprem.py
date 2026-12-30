from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_HOSTPORT, HTTPSERVER_URL


class TestGitlab_OnPrem(ModuleTestBase):
    targets = [HTTPSERVER_URL]
    modules_overrides = ["gitlab_onprem", "http"]
    config_overrides = {"modules": {"gitlab_onprem": {"api_key": "asdf", "api_key_hosts": ["127.0.0.1"]}}}

    async def setup_before_prep(self, module_test):
        module_test.httpserver.expect_request("/").respond_with_data(headers={"X-Gitlab-Meta": "asdf"})
        module_test.httpserver.expect_request(
            "/api/v4/projects", query_string="simple=true", headers={"Authorization": "Bearer asdf"}
        ).respond_with_json(
            [
                {
                    "id": 33,
                    "description": None,
                    "name": "wildbot",
                    "name_with_namespace": "wildbot / WILDBOT",
                    "path": "wildbot",
                    "path_with_namespace": "wildbotgroup/wildbot",
                    "created_at": "2023-09-07T15:14:05.540Z",
                    "default_branch": "master",
                    "tag_list": [],
                    "topics": [],
                    "ssh_url_to_repo": f"git@{HTTPSERVER_HOSTPORT}:wildbot/wildbot.git",
                    "http_url_to_repo": f"{HTTPSERVER_URL}/wildbotgroup/wildbot.git",
                    "web_url": f"{HTTPSERVER_URL}/wildbotgroup/wildbot",
                    "readme_url": f"{HTTPSERVER_URL}/wildbotgroup/wildbot/-/blob/master/README.md",
                    "forks_count": 0,
                    "avatar_url": None,
                    "star_count": 1,
                    "last_activity_at": "2024-03-11T19:13:20.691Z",
                    "namespace": {
                        "id": 9,
                        "name": "wildbotgroup",
                        "path": "wildbotgroup",
                        "kind": "group",
                        "full_path": "wildbotgroup",
                        "parent_id": None,
                        "avatar_url": "/uploads/-/system/group/avatar/9/index.png",
                        "web_url": f"{HTTPSERVER_URL}/groups/wildbotgroup",
                    },
                },
            ],
        )
        module_test.httpserver.expect_request(
            "/api/v4/groups", query_string="simple=true", headers={"Authorization": "Bearer asdf"}
        ).respond_with_json(
            [
                {
                    "id": 9,
                    "web_url": f"{HTTPSERVER_URL}/groups/wildbotgroup",
                    "name": "wildbotgroup",
                    "path": "wildbotgroup",
                    "description": "OSINT automation for hackers.",
                    "visibility": "public",
                    "share_with_group_lock": False,
                    "require_two_factor_authentication": False,
                    "two_factor_grace_period": 48,
                    "project_creation_level": "developer",
                    "auto_devops_enabled": None,
                    "subgroup_creation_level": "owner",
                    "emails_disabled": False,
                    "emails_enabled": True,
                    "mentions_disabled": None,
                    "lfs_enabled": True,
                    "math_rendering_limits_enabled": True,
                    "lock_math_rendering_limits_enabled": False,
                    "default_branch_protection": 2,
                    "default_branch_protection_defaults": {
                        "allowed_to_push": [{"access_level": 30}],
                        "allow_force_push": True,
                        "allowed_to_merge": [{"access_level": 30}],
                    },
                    "avatar_url": f"{HTTPSERVER_URL}/uploads/-/system/group/avatar/9/index.png",
                    "request_access_enabled": False,
                    "full_name": "wildbotgroup",
                    "full_path": "wildbotgroup",
                    "created_at": "2018-05-15T14:31:12.027Z",
                    "parent_id": None,
                    "organization_id": 1,
                    "shared_runners_setting": "enabled",
                    "ldap_cn": None,
                    "ldap_access": None,
                    "marked_for_deletion_on": None,
                    "wiki_access_level": "enabled",
                }
            ]
        )
        module_test.httpserver.expect_request(
            "/api/v4/groups/wildbotgroup/projects", query_string="simple=true", headers={"Authorization": "Bearer asdf"}
        ).respond_with_json(
            [
                {
                    "id": 33,
                    "description": None,
                    "name": "wildbot2",
                    "name_with_namespace": "wildbotgroup / wildbot2",
                    "path": "wildbot2",
                    "path_with_namespace": "wildbotgroup/wildbot2",
                    "created_at": "2023-09-07T15:14:05.540Z",
                    "default_branch": "master",
                    "tag_list": [],
                    "topics": [],
                    "ssh_url_to_repo": "git@blacklanternsecurity.com:wildbotgroup/wildbot2.git",
                    "http_url_to_repo": f"{HTTPSERVER_URL}/wildbotgroup/wildbot2.git",
                    "web_url": f"{HTTPSERVER_URL}/wildbotgroup/wildbot2",
                    "readme_url": f"{HTTPSERVER_URL}/wildbotgroup/wildbot2/-/blob/master/README.md",
                    "forks_count": 0,
                    "avatar_url": None,
                    "star_count": 1,
                    "last_activity_at": "2024-03-11T19:13:20.691Z",
                    "namespace": {
                        "id": 9,
                        "name": "wildbotgroup",
                        "path": "wildbotgroup",
                        "kind": "group",
                        "full_path": "wildbotgroup",
                        "parent_id": None,
                        "avatar_url": "/uploads/-/system/group/avatar/9/index.png",
                        "web_url": f"{HTTPSERVER_URL}/groups/wildbotgroup",
                    },
                },
            ]
        )
        module_test.httpserver.expect_request(
            "/api/v4/users/wildbotgroup/projects", query_string="simple=true", headers={"Authorization": "Bearer asdf"}
        ).respond_with_json(
            [
                {
                    "id": 33,
                    "description": None,
                    "name": "wildbot3",
                    "name_with_namespace": "wildbotgroup / wildbot3",
                    "path": "wildbot3",
                    "path_with_namespace": "wildbotgroup/wildbot3",
                    "created_at": "2023-09-07T15:14:05.540Z",
                    "default_branch": "master",
                    "tag_list": [],
                    "topics": [],
                    "ssh_url_to_repo": "git@blacklanternsecurity.com:wildbotgroup/wildbot3.git",
                    "http_url_to_repo": f"{HTTPSERVER_URL}/wildbotgroup/wildbot3.git",
                    "web_url": f"{HTTPSERVER_URL}/wildbotgroup/wildbot3",
                    "readme_url": f"{HTTPSERVER_URL}/wildbotgroup/wildbot3/-/blob/master/README.md",
                    "forks_count": 0,
                    "avatar_url": None,
                    "star_count": 1,
                    "last_activity_at": "2024-03-11T19:13:20.691Z",
                    "namespace": {
                        "id": 9,
                        "name": "wildbotgroup",
                        "path": "wildbotgroup",
                        "kind": "group",
                        "full_path": "wildbotgroup",
                        "parent_id": None,
                        "avatar_url": "/uploads/-/system/group/avatar/9/index.png",
                        "web_url": f"{HTTPSERVER_URL}/groups/wildbotgroup",
                    },
                },
            ]
        )

    def check(self, module_test, events):
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "TECHNOLOGY"
                and e.data["technology"] == "gitlab"
                and e.data["url"] == f"{HTTPSERVER_URL}/"
            ]
        )
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "SOCIAL"
                and e.data["platform"] == "gitlab"
                and e.data["profile_name"] == "wildbotgroup"
                and e.data["url"] == f"{HTTPSERVER_URL}/wildbotgroup"
                and str(e.module) == "gitlab_onprem"
            ]
        )
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "CODE_REPOSITORY"
                and "git" in e.tags
                and e.data["url"] == f"{HTTPSERVER_URL}/wildbotgroup/wildbot"
            ]
        )
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "CODE_REPOSITORY"
                and "git" in e.tags
                and e.data["url"] == f"{HTTPSERVER_URL}/wildbotgroup/wildbot2"
            ]
        )
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "CODE_REPOSITORY"
                and "git" in e.tags
                and e.data["url"] == f"{HTTPSERVER_URL}/wildbotgroup/wildbot3"
            ]
        )


class TestGitlab_OnPrem_Token_Withheld(ModuleTestBase):
    """
    The access token is only sent to the hosts in api_key_hosts. A GitLab server that isn't one of them
    is still queried, without the token.
    """

    targets = [HTTPSERVER_URL]
    modules_overrides = ["gitlab_onprem", "http"]
    config_overrides = {"modules": {"gitlab_onprem": {"api_key": "asdf"}}}

    async def setup_before_prep(self, module_test):
        module_test.httpserver.expect_request("/").respond_with_data(headers={"X-Gitlab-Meta": "asdf"})
        module_test.httpserver.expect_request("/api/v4/projects").respond_with_json(
            [{"id": 33, "web_url": f"{HTTPSERVER_URL}/wildbotgroup/wildbot"}]
        )
        module_test.httpserver.expect_request("/api/v4/groups").respond_with_json([])

    def check(self, module_test, events):
        api_requests = [request for request, _ in module_test.httpserver.log if request.path.startswith("/api/v4/")]
        assert {request.path for request in api_requests} == {"/api/v4/projects", "/api/v4/groups"}
        assert not any("Authorization" in request.headers for request in api_requests), "The token was sent"
        assert 1 == len(
            [e for e in events if e.type == "CODE_REPOSITORY" and e.data["url"] == f"{HTTPSERVER_URL}/wildbotgroup/wildbot"]
        )
        # the scan runs in the module_test fixture, so its log records belong to the setup phase
        log_text = "\n".join(r.message for r in module_test.caplog.get_records("setup"))
        assert "api_key_hosts is empty" in log_text, "Expected a warning that the token won't be sent"


class TestGitlab_OnPrem_Advertised_Urls(ModuleTestBase):
    """
    Repositories and groups are reported on the instance that was queried, whatever host its response names.
    """

    targets = [HTTPSERVER_URL]
    modules_overrides = ["gitlab_onprem", "http"]

    async def setup_before_prep(self, module_test):
        namespace = {
            "path": "wildbotgroup",
            "full_path": "wildbotgroup",
            "web_url": "https://gitlab.evilcorp.com/groups/wildbotgroup",
        }
        module_test.httpserver.expect_request("/").respond_with_data(headers={"X-Gitlab-Meta": "asdf"})
        module_test.httpserver.expect_request("/api/v4/projects").respond_with_json(
            [
                {"id": 33, "web_url": "https://gitlab.evilcorp.com/wildbotgroup/wildbot", "namespace": namespace},
                # no scheme and no leading slash, so the whole value is a path
                {"id": 34, "web_url": ".evilcorp.net/wildbotgroup/wildbot2"},
            ]
        )
        module_test.httpserver.expect_request("/api/v4/groups").respond_with_json([])
        module_test.httpserver.expect_request("/api/v4/groups/wildbotgroup/projects").respond_with_json([])
        module_test.httpserver.expect_request("/api/v4/users/wildbotgroup/projects").respond_with_json([])

    def check(self, module_test, events):
        assert 1 == len(
            [e for e in events if e.type == "CODE_REPOSITORY" and e.data["url"] == f"{HTTPSERVER_URL}/wildbotgroup/wildbot"]
        )
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "CODE_REPOSITORY" and e.data["url"] == f"{HTTPSERVER_URL}/.evilcorp.net/wildbotgroup/wildbot2"
            ]
        )
        assert 1 == len([e for e in events if e.type == "SOCIAL" and e.data["url"] == f"{HTTPSERVER_URL}/wildbotgroup"])
        assert not [e for e in events if "gitlab.evilcorp.com" in str(e.data)], "An advertised host was used"
        # the group is looked up on the instance itself
        paths = {request.path for request, _ in module_test.httpserver.log}
        assert {"/api/v4/groups/wildbotgroup/projects", "/api/v4/users/wildbotgroup/projects"} <= paths


class TestGitlab_OnPrem_Token_Not_Shared(ModuleTestBase):
    """
    The access token belongs to gitlab_onprem. The modules that share a GitHub token don't pick it up.
    """

    targets = [HTTPSERVER_URL]
    modules_overrides = ["gitlab_onprem", "github_org"]
    config_overrides = {"modules": {"gitlab_onprem": {"api_key": "asdf"}}}

    async def setup_before_prep(self, module_test):
        module_test.blasthttp_mock.add_response(url="https://api.github.com/zen")

    def check(self, module_test, events):
        assert module_test.scan.modules["github_org"].api_key is None, "github_org took the GitLab token"
