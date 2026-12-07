;; all4y addition to Metabase (AGPL). Not part of upstream Metabase.
(ns metabase.sso.integrations.keycloak
  "Keycloak SSO endpoints (OIDC authorization code flow, GET only).

   1. GET /auth/sso/keycloak            redirects to the realm's authorization endpoint
   2. GET /auth/sso/keycloak/callback   exchanges the code, creates the session"
  (:require
   [clojure.string :as str]
   [java-time.api :as t]
   [metabase.auth-identity.core :as auth-identity]
   [metabase.request.core :as request]
   [metabase.sso.core :as sso]
   [metabase.sso.providers.keycloak :as keycloak.provider]
   [metabase.sso.settings :as sso-settings]
   [metabase.util.i18n :refer [tru]]
   [metabase.util.log :as log]
   [ring.util.response :as response]))

(set! *warn-on-reflection* true)

(defn- check-prereqs!
  "The realm configured for the request's host. Throws when Keycloak login is off or the host is unknown."
  [request]
  (when-not (sso-settings/keycloak-enabled)
    (throw (ex-info (tru "Keycloak authentication is not enabled") {:status-code 400})))
  (or (sso-settings/keycloak-realm-for-host (keycloak.provider/request-host request))
      (throw (ex-info (tru "Single sign-on is not configured for this address") {:status-code 400}))))

(defn- local-redirect
  "Only paths inside this Metabase are accepted as the page to return to; anything else becomes \"/\"."
  [redirect]
  (if (and (string? redirect)
           (str/starts-with? redirect "/")
           (not (str/starts-with? redirect "//"))
           (not (str/includes? redirect "\\")))
    redirect
    "/"))

(defn sso-initiate
  "Start the Keycloak login: redirect to the authorization endpoint of the realm configured for this host."
  [request]
  (let [realm        (check-prereqs! request)
        redirect-url (local-redirect (get-in request [:params :redirect]))
        auth-result  (auth-identity/authenticate :provider/keycloak
                                                 (assoc request :redirect-uri (keycloak.provider/redirect-uri realm)))]
    (if (= :redirect (:success? auth-result))
      (sso/wrap-oidc-redirect auth-result request :keycloak redirect-url {:browser-id (:browser-id request)})
      (throw (ex-info (or (:message auth-result) (tru "Failed to start single sign-on"))
                      {:status-code 500})))))

(defn sso-callback
  "Handle the Keycloak callback with the authorization code."
  [request]
  (let [realm                (check-prereqs! request)
        {:keys [code state]} (:params request)
        login-result         (auth-identity/login! :provider/keycloak
                                                   (assoc request
                                                          :code code
                                                          :state state
                                                          :oidc-provider :keycloak
                                                          :redirect-uri (keycloak.provider/redirect-uri realm)
                                                          :device-info (request/device-info request)))]
    (if (:success? login-result)
      (let [base-response (-> (response/redirect (local-redirect (:redirect-url login-result)))
                              (sso/clear-oidc-state-cookie))]
        (log/infof "Keycloak login successful (realm %s)" (get realm "realm"))
        (if-let [session (:session login-result)]
          (request/set-session-cookies request base-response session (t/zoned-date-time (t/zone-id "GMT")))
          base-response))
      (let [error-msg (or (:message login-result) (tru "Single sign-on failed"))]
        (log/errorf "Keycloak login failed (realm %s): %s" (get realm "realm") error-msg)
        (throw (ex-info (str error-msg) {:status-code 401}))))))
