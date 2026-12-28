package main

// The sign-in check: signs a new test user up in the app's Cognito user pool and
// tries to sign them in. A fresh user is unconfirmed until they verify their
// email, so the expected sign-in answer is UserNotConfirmedException.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

var cognitoHTTP = &http.Client{Timeout: 10 * time.Second}

func cognitoCall(region, target string, body map[string]any) (int, map[string]any, error) {
	payload, _ := json.Marshal(body)
	request, err := http.NewRequest(http.MethodPost, fmt.Sprintf("https://cognito-idp.%s.amazonaws.com/", region), bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/x-amz-json-1.1")
	request.Header.Set("X-Amz-Target", "AWSCognitoIdentityProviderService."+target)
	response, err := cognitoHTTP.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	answer := map[string]any{}
	_ = json.Unmarshal(raw, &answer)
	return response.StatusCode, answer, nil
}

func randomHex(n int) string {
	value := make([]byte, n)
	_, _ = rand.Read(value)
	return hex.EncodeToString(value)
}

func signinCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	pool, client, region := os.Getenv("COGNITO_USER_POOL_ID"), os.Getenv("COGNITO_CLIENT_ID"), os.Getenv("COGNITO_REGION")
	result := map[string]any{"pool_configured": pool != "" && client != "" && region != ""}
	if pool == "" || client == "" || region == "" {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(result)
		return
	}
	email := "davdeploy-signin-check-" + randomHex(6) + "@example.com"
	password := "Aa1-" + randomHex(12)
	status, answer, err := cognitoCall(region, "SignUp", map[string]any{
		"ClientId": client, "Username": email, "Password": password,
		"UserAttributes": []map[string]string{{"Name": "email", "Value": email}},
	})
	result["sign_up_status"] = status
	result["user_confirmed"] = answer["UserConfirmed"]
	result["user_sub_returned"] = answer["UserSub"] != nil
	if err != nil {
		result["sign_up_error"] = err.Error()
	} else if answer["__type"] != nil {
		result["sign_up_error"] = answer["__type"]
	}
	status, answer, err = cognitoCall(region, "InitiateAuth", map[string]any{
		"ClientId": client, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": email, "PASSWORD": password},
	})
	result["sign_in_status"] = status
	if err != nil {
		result["sign_in_error"] = err.Error()
	} else {
		result["sign_in_error"] = answer["__type"]
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
