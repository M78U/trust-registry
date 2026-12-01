//go:build maintainer

package sources

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

func TestSubmissionObservationWithoutReviewBatch(t *testing.T){
	at:=time.Date(2026,11,27,0,0,0,0,time.UTC)
	raw,observation,err:=ObserveLocalSource("satl-list",[]byte("source observation"),at)
	if err!=nil{t.Fatal(err)}
	p,r,err:=BuildSubmission(SubmissionObservation,raw,observation.ObservationSHA256)
	if err!=nil||r.SourceID!="satl-list"||r.Observation==nil||r.Observation.Mode!="LOCAL_INPUT"||r.ReleaseAuthorized||r.TrustStatus!="NOT_ESTABLISHED"{t.Fatal(r,err)}
	again,_,err:=BuildSubmission(SubmissionObservation,raw,observation.ObservationSHA256)
	if err!=nil||!bytes.Equal(p,again){t.Fatal("non-deterministic package",err)}
	got,err:=InspectSubmission(p,r.SubmissionSHA256)
	if err!=nil||got.SubmissionSHA256!=r.SubmissionSHA256||got.SourceAuthentication!="NOT_ESTABLISHED"{t.Fatal(got,err)}
}

func TestSubmissionRejectsForgedMetadataAndPins(t *testing.T){
	at:=time.Date(2026,11,27,0,0,0,0,time.UTC)
	raw,o,err:=ObserveLocalSource("sheca-repository",[]byte("catalog"),at)
	if err!=nil{t.Fatal(err)}
	p,r,err:=BuildSubmission(SubmissionObservation,raw,o.ObservationSHA256)
	if err!=nil{t.Fatal(err)}
	if _,err:=InspectSubmission(p,o.ObservationSHA256);err==nil{t.Fatal("wrong package pin accepted")}
	altered:=bytes.Replace(p,[]byte(`"sourceId":"sheca-repository"`),[]byte(`"sourceId":"satl-list"`),1)
	if _,err:=InspectSubmission(altered,intakeHash(altered));err==nil{t.Fatal("forged source accepted")}
	altered=append(bytes.Clone(p[:len(p)-2]),[]byte(`,"trustStatus":"TRUSTED"}`+"\n")...)
	if _,err:=InspectSubmission(altered,intakeHash(altered));err==nil{t.Fatal("extra trust field accepted")}
	if _,err:=InspectSubmission(append(bytes.Clone(p),' '),intakeHash(append(bytes.Clone(p),' ')));err==nil{t.Fatal("noncanonical package accepted")}
	if _,_,err:=BuildSubmission("TRUST_ASSERTION",raw,o.ObservationSHA256);err==nil{t.Fatal("unsupported assertion accepted")}
	if _,_,err:=BuildSubmission(SubmissionObservation,raw,r.SubmissionSHA256);err==nil{t.Fatal("wrong artifact pin accepted")}
}

func TestSubmissionCertificateArchiveReplay(t *testing.T){
	at:=time.Date(2026,11,27,0,0,0,0,time.UTC)
	key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
	tpl:=&x509.Certificate{SerialNumber:big.NewInt(3),Subject:pkix.Name{CommonName:"Synthetic submission CA"},NotBefore:at,NotAfter:at.AddDate(1,0,0),BasicConstraintsValid:true,IsCA:true,KeyUsage:x509.KeyUsageCertSign}
	der,err:=x509.CreateCertificate(rand.Reader,tpl,tpl,&key.PublicKey,key);if err!=nil{t.Fatal(err)}
	c,err:=SHECA();if err!=nil{t.Fatal(err)}
	endpoints,err:=Endpoints();if err!=nil{t.Fatal(err)}
	id:="uca-global-g2"
	h:=sha1.Sum(der)
	for i:=range c.Entries{if c.Entries[i].ID==id{c.Entries[i].PublishedSHA1=hex.EncodeToString(h[:])}}
	for i:=range endpoints{if endpoints[i].ListingID==id{v:=*endpoints[i].PublishedSHA256;v.Fingerprint=intakeHash(der);endpoints[i].PublishedSHA256=&v}}
	a,err:=buildArchiveObservation(c,endpoints,id,der,at,false,localArchiveMode);if err!=nil{t.Fatal(err)}
	raw,err:=archiveBytes(a);if err!=nil{t.Fatal(err)}
	p,r,err:=buildSubmission(SubmissionCertificate,raw,intakeHash(raw),c,endpoints)
	if err!=nil||len(p)==0||r.Certificate==nil||r.Certificate.CertificateSHA256!=intakeHash(der)||r.Certificate.ObservationMode!=localArchiveMode||r.ReleaseAuthorized{t.Fatal(r,err)}
	altered:=bytes.Replace(raw,[]byte(`"legacyOnlyAllowed":false`),[]byte(`"legacyOnlyAllowed":true`),1)
	if _,_,err:=buildSubmission(SubmissionCertificate,altered,intakeHash(altered),c,endpoints);err==nil{t.Fatal("altered archive accepted")}
	if _,_,err:=BuildSubmission(SubmissionCertificate,raw,intakeHash(raw));err==nil{t.Fatal("synthetic archive accepted under real catalog")}
}
