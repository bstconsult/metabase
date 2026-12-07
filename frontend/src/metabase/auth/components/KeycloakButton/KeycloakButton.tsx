// all4y addition to Metabase (AGPL). Not part of upstream Metabase.
import { useSetting } from "metabase/settings";

import { AuthCardButton, AuthTextButton } from "../AuthButton";

interface KeycloakButtonProps {
  isCard?: boolean;
  redirectUrl?: string;
}

// Starts the Keycloak login with a full page load: /auth/sso/keycloak is a server route that redirects to the
// identity provider. The realm is chosen on the server from the host name.
export const KeycloakButton = ({ isCard, redirectUrl }: KeycloakButtonProps) => {
  const label = useSetting("keycloak-login-label");

  const handleClick = () => {
    const query = redirectUrl
      ? `?redirect=${encodeURIComponent(redirectUrl)}`
      : "";
    window.location.assign(`/auth/sso/keycloak${query}`);
  };

  const Button = isCard ? AuthCardButton : AuthTextButton;

  return <Button onClick={handleClick}>{label}</Button>;
};
