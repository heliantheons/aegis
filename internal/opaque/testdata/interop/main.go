// Test-only JSON-lines bridge for the Pallas WASM client interoperability suite.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/heliantheons/aegis/internal/cache"
	"github.com/heliantheons/aegis/internal/opaque"
	"github.com/heliantheons/aegis/models"
)

type store struct {
	creds  map[string]models.UserCredential
	regs   map[string]*cache.OPAQUERegistrationSession
	logins map[string]*cache.OPAQUELoginSession
}

func (s *store) ListUserCredentialsByType(_ context.Context, openid, kind string) ([]models.UserCredential, error) {
	var creds []models.UserCredential
	for _, cred := range s.creds {
		if cred.OpenID == openid && cred.Type == kind {
			creds = append(creds, cred)
		}
	}
	return creds, nil
}

func (s *store) CreateCredential(_ context.Context, cred *models.UserCredential) error {
	s.creds[*cred.CredentialID] = *cred
	return nil
}

func (s *store) PatchCredential(_ context.Context, id string, updates map[string]any) error {
	cred := s.creds[id]
	if secret, ok := updates["secret"].(string); ok {
		cred.Secret = secret
	}
	s.creds[id] = cred
	return nil
}

func (s *store) SaveOPAQUERegistrationSession(_ context.Context, uid string, reg *cache.OPAQUERegistrationSession, _ time.Duration) error {
	s.regs[uid] = reg
	return nil
}

func (s *store) ConsumeOPAQUERegistrationSession(_ context.Context, uid string) (*cache.OPAQUERegistrationSession, error) {
	reg, ok := s.regs[uid]
	if !ok {
		return nil, cache.ErrOPAQUESessionNotFound
	}
	delete(s.regs, uid)
	return reg, nil
}

func (s *store) SaveOPAQUELoginSession(_ context.Context, login *cache.OPAQUELoginSession, _ time.Duration) error {
	s.logins[login.FlowID] = login
	return nil
}

func (s *store) ConsumeOPAQUELoginSession(_ context.Context, flowID string) (*cache.OPAQUELoginSession, error) {
	login, ok := s.logins[flowID]
	if !ok {
		return nil, cache.ErrOPAQUESessionNotFound
	}
	delete(s.logins, flowID)
	return login, nil
}

type request struct {
	Action  string `json:"action"`
	Message string `json:"message"`
	UID     string `json:"uid"`
	FlowID  string `json:"flow_id"`
	Unknown bool   `json:"unknown"`
}

type response struct {
	UID     string `json:"uid,omitempty"`
	Message string `json:"message,omitempty"`
	OpenID  string `json:"openid,omitempty"`
	Error   string `json:"error,omitempty"`
}

func execute(ctx context.Context, svc *opaque.Service, req request) response {
	var result response
	var err error
	switch req.Action {
	case "register":
		result.UID, result.Message, err = svc.BeginRegistration(ctx, "user-1", req.Message)
	case "registered":
		result.OpenID, err = svc.FinishRegistration(ctx, req.UID, req.Message)
	case "login":
		var subject *opaque.LoginSubject
		if !req.Unknown {
			subject = &opaque.LoginSubject{OpenID: "user-1", TOpenID: "staff-1", Active: true}
		}
		result.Message, err = svc.BeginLogin(ctx, req.FlowID, "staff", "alice@example.com", req.Message, subject)
	case "finish":
		var info *models.TUserInfo
		info, err = svc.FinishLogin(ctx, req.FlowID, "staff", "alice@example.com", req.Message)
		if err == nil {
			result.OpenID = info.TOpenID
		}
	default:
		err = errors.New("unknown test action")
	}
	if err != nil {
		result.Error = err.Error()
	}
	return result
}

func main() {
	seed := make([]byte, 48)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	s := &store{creds: make(map[string]models.UserCredential), regs: make(map[string]*cache.OPAQUERegistrationSession), logins: make(map[string]*cache.OPAQUELoginSession)}
	svc, err := opaque.NewServiceFromSeed(seed, s, s)
	if err != nil {
		panic(err)
	}
	scanner := bufio.NewScanner(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var req request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			panic(err)
		}
		if err := encoder.Encode(execute(context.Background(), svc, req)); err != nil {
			panic(err)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
