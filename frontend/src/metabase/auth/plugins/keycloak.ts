// all4y addition to Metabase (AGPL). Not part of upstream Metabase.
import { KeycloakButton } from "metabase/auth/components/KeycloakButton";
import { PLUGIN_AUTH_PROVIDERS } from "metabase/plugins";
import MetabaseSettings from "metabase/utils/settings";

PLUGIN_AUTH_PROVIDERS.providers.push((providers) => {
  const keycloakProvider = {
    name: "keycloak",
    Button: KeycloakButton,
  };

  return MetabaseSettings.get("keycloak-enabled")
    ? [keycloakProvider, ...providers]
    : providers;
});
