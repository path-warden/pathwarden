# P16 provider qualification sources

The catalog is a protocol recipe, not vendor qualification. Vendor documentation establishes configuration facts; only `qualification-results.json` records Pathwarden observations.

- **Keycloak OIDC/SAML:** [OIDC layers](https://www.keycloak.org/securing-apps/oidc-layers), [SAML client configuration](https://www.keycloak.org/docs/26.8.2/server_admin/#_client-saml-configuration), [ACR-to-assurance mapping](https://www.keycloak.org/docs/26.8.2/server_admin/#_mapping-acr-to-loa-realm).
- **Okta OIDC/SAML:** [authorization servers](https://developer.okta.com/docs/concepts/auth-servers/), [step-up authentication](https://developer.okta.com/docs/guides/step-up-authentication/main/), [SAML fields](https://help.okta.com/en-us/content/topics/apps/aiw-saml-reference.htm), [SLO](https://help.okta.com/en-us/content/topics/apps/apps_single_logout.htm).
- **GitLab OIDC:** [provider and claims](https://docs.gitlab.com/integration/openid_connect_provider/), [discovery](https://gitlab.com/.well-known/openid-configuration).
- **OneLogin SAML:** [custom connector field reference](https://onelogin.service-now.com/kb_view.do?sys_kb_id=8a1f3d501b392510c12a41d5ec4bcbcc).
- **AD FS SAML:** [relying-party trust settings](https://learn.microsoft.com/en-us/powershell/module/adfs/set-adfsrelyingpartytrust), [version-specific context rules](https://learn.microsoft.com/en-us/previous-versions/adfs-2.0/hh599318%28v=msdn.10%29).
- **JumpCloud SAML:** [custom SAML application](https://jumpcloud.com/support/sso-using-custom-saml-application-connectors), [connector fields](https://jumpcloud.com/support/sso-application-connector-fields).
- **PingOne OIDC:** [OIDC application settings](https://docs.pingidentity.com/pingone/applications/p1_edit_application_oidc.html), [token authentication](https://docs.pingidentity.com/pingone/applications/p1_token_endpoint_authentication_methods.html), [step-up](https://docs.pingidentity.com/pingone/authentication/p1_stepup_authentication_for_apis.html).
- **PingFederate SAML:** [ACS settings](https://docs.pingidentity.com/pingfederate/13.1/administrators_reference_guide/help_spprotocolsettingstasklet_assertionconsumerservicestate.html).
- **NetIQ Access Manager OIDC:** [OAuth application developer guide](https://www.microfocus.com/documentation/access-manager/developer-documentation-5.1/pdfdoc/oauth-application-developer-guide/oauth-application-developer-guide.pdf).
- **Duo boundary:** [generic SAML integration](https://duo.com/docs/sso-generic); Duo is upstream policy, not a native connector row.

These sources do not justify MFA claims by themselves. Qualification must record returned ACR/authentication time or SAML authentication context, the configured policy, and a negative weaker/stale case. No remote tenant was exercised for this catalog; only the pinned disposable Keycloak lanes are `observed-offline`.
