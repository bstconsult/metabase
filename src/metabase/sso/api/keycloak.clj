;; all4y addition to Metabase (AGPL). Not part of upstream Metabase.
(ns metabase.sso.api.keycloak
  "Routes for Keycloak SSO authentication."
  (:require
   [metabase.api.macros :as api.macros]
   [metabase.sso.integrations.keycloak :as keycloak-integration]
   [metabase.util.log :as log]))

;; GET /auth/sso/keycloak
#_{:clj-kondo/ignore [:metabase/validate-defendpoint-has-response-schema]}
(api.macros/defendpoint :get "/"
  "Start the Keycloak SSO flow."
  [_route-params _query-params _body request]
  (try
    (keycloak-integration/sso-initiate request)
    (catch Throwable e
      (log/errorf "Error starting Keycloak SSO: %s" (ex-message e))
      (throw e))))

;; GET /auth/sso/keycloak/callback
#_{:clj-kondo/ignore [:metabase/validate-defendpoint-has-response-schema]}
(api.macros/defendpoint :get "/callback"
  "Keycloak OIDC callback."
  [_route-params _query-params _body request]
  (try
    (keycloak-integration/sso-callback request)
    (catch Throwable e
      (log/errorf "Error handling the Keycloak callback: %s" (ex-message e))
      (throw e))))

(def ^{:arglists '([request respond raise])} routes
  "`/auth/sso/keycloak` routes."
  (api.macros/ns-handler *ns*))
