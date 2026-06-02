package core

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/go-resty/resty/v2"
)

type GoPhish struct {
	AdminUrl          *url.URL
	ApiKey            string
	InsecureTLS       bool
	SubmitCredentials bool
	HashPasswords     bool
}

type ResultRequest struct {
	Address   string `json:"address"`
	UserAgent string `json:"user_agent"`
}

type CredentialsSubmitRequest struct {
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
	Address   string `json:"address"`
	UserAgent string `json:"user_agent"`
}

func NewGoPhish() *GoPhish {
	return &GoPhish{}
}

func (o *GoPhish) Setup(adminUrl string, apiKey string, insecureTLS bool) error {
	return o.SetupWithOptions(adminUrl, apiKey, insecureTLS, false, false)
}

func (o *GoPhish) SetupWithOptions(adminUrl string, apiKey string, insecureTLS bool, submitCredentials bool, hashPasswords bool) error {
	var u *url.URL = nil
	var err error
	if adminUrl != "" {
		u, err = url.ParseRequestURI(adminUrl)
		if err != nil {
			return err
		}
	}
	o.AdminUrl = u
	o.ApiKey = apiKey
	o.InsecureTLS = insecureTLS
	o.SubmitCredentials = submitCredentials
	o.HashPasswords = hashPasswords
	return nil
}

func (o *GoPhish) Test() error {
	err := o.validateSetup()
	if err != nil {
		return err
	}

	var reqUrl url.URL = *o.AdminUrl
	reqUrl.Path = fmt.Sprintf("/api/campaigns")
	return o.apiRequest(reqUrl.String(), nil)
}

func (o *GoPhish) ReportEmailOpened(rid string, address string, userAgent string) error {
	err := o.validateSetup()
	if err != nil {
		return err
	}

	req := ResultRequest{
		Address:   address,
		UserAgent: userAgent,
	}

	content, err := json.Marshal(req)
	if err != nil {
		return err
	}

	var reqUrl url.URL = *o.AdminUrl
	reqUrl.Path = fmt.Sprintf("/api/results/%s/open", rid)
	return o.apiRequest(reqUrl.String(), content)
}

func (o *GoPhish) ReportEmailLinkClicked(rid string, address string, userAgent string) error {
	err := o.validateSetup()
	if err != nil {
		return err
	}

	req := ResultRequest{
		Address:   address,
		UserAgent: userAgent,
	}

	content, err := json.Marshal(req)
	if err != nil {
		return err
	}

	var reqUrl url.URL = *o.AdminUrl
	reqUrl.Path = fmt.Sprintf("/api/results/%s/click", rid)
	return o.apiRequest(reqUrl.String(), content)
}

func (o *GoPhish) ReportCredentialsSubmitted(rid string, address string, userAgent string) error {
	return o.ReportCredentialsSubmittedFull(rid, address, userAgent, "", "")
}

func (o *GoPhish) ReportCredentialsSubmittedFull(rid string, address string, userAgent string, username string, password string) error {
	err := o.validateSetup()
	if err != nil {
		return err
	}

	var content []byte
	var errMarshal error

	if o.SubmitCredentials && username != "" {
		pass := password
		if o.HashPasswords && pass != "" {
			pass = hashPasswordSHA256(pass)
		}
		req := CredentialsSubmitRequest{
			Username:  username,
			Password:  pass,
			Address:   address,
			UserAgent: userAgent,
		}
		content, errMarshal = json.Marshal(req)
	} else {
		req := ResultRequest{
			Address:   address,
			UserAgent: userAgent,
		}
		content, errMarshal = json.Marshal(req)
	}
	if errMarshal != nil {
		return errMarshal
	}

	var reqUrl url.URL = *o.AdminUrl
	reqUrl.Path = fmt.Sprintf("/api/results/%s/submit", rid)
	return o.apiRequest(reqUrl.String(), content)
}

func hashPasswordSHA256(password string) string {
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:])
}

func (o *GoPhish) apiRequest(reqUrl string, content []byte) error {

	var err error
	var resp *resty.Response
	cl := resty.New()

	cl.SetTLSClientConfig(&tls.Config{
		InsecureSkipVerify: o.InsecureTLS,
	})

	req := cl.R().
		SetHeader("Content-Type", "application/json").
		SetAuthToken(o.ApiKey)

	if content != nil {
		resp, err = req.SetBody(content).Post(reqUrl)
	} else {
		resp, err = req.Get(reqUrl)
	}

	if err != nil {
		return err
	}
	switch resp.StatusCode() {
	case 200:
		return nil
	case 401:
		return fmt.Errorf("invalid api key")
	default:
		return fmt.Errorf("status: %d", resp.StatusCode())
	}
}

func (o *GoPhish) validateSetup() error {
	if o.AdminUrl == nil {
		return fmt.Errorf("admin url is not set")
	}
	if o.ApiKey == "" {
		return fmt.Errorf("api key is not set")
	}
	return nil
}
