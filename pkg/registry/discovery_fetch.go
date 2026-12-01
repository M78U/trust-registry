package registry

import (
 "context"
 "crypto/ed25519"
 "crypto/tls"
 "errors"
 "fmt"
 "io"
 "mime"
 "net/http"
 "time"
)

const DiscoveryDatasetURL = "https://trust.m78u.com/v1/datasets/latest.json"
const MaxStaticDiscoveryDatasetBytes = 25 << 20

// DownloadDiscoveryDataset fetches the fixed public endpoint without following
// redirects or sending user certificates, keys, or state. Returned bytes
// remain untrusted until authenticated by the independent publisher key.
func DownloadDiscoveryDataset(ctx context.Context)([]byte,error){
 transport:=&http.Transport{
  Proxy:http.ProxyFromEnvironment,
  TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12},
  TLSHandshakeTimeout:10*time.Second,
  ResponseHeaderTimeout:15*time.Second,
  DisableCompression:true,
  MaxResponseHeaderBytes:32<<10,
 }
 defer transport.CloseIdleConnections()
 client:=&http.Client{Transport:transport,Timeout:30*time.Second,CheckRedirect:func(_ *http.Request,_ []*http.Request)error{return http.ErrUseLastResponse}}
 return downloadDiscoveryDataset(ctx,client,DiscoveryDatasetURL)
}

func downloadDiscoveryDataset(ctx context.Context,client *http.Client,url string)([]byte,error){
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,url,nil);if err!=nil{return nil,err}
 req.Header.Set("Accept","application/json")
 req.Header.Set("Accept-Encoding","identity")
 req.Header.Set("Cache-Control","no-cache")
 resp,err:=client.Do(req);if err!=nil{return nil,err};defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK{return nil,fmt.Errorf("discovery download HTTP %d",resp.StatusCode)}
 media,_,err:=mime.ParseMediaType(resp.Header.Get("Content-Type"))
 if err!=nil||media!="application/json"{return nil,errors.New("unexpected discovery content type")}
 if encoding:=resp.Header.Get("Content-Encoding");encoding!=""&&encoding!="identity"{return nil,errors.New("unexpected discovery content encoding")}
 if resp.ContentLength>MaxStaticDiscoveryDatasetBytes{return nil,errors.New("discovery download size limit")}
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,MaxStaticDiscoveryDatasetBytes+1));if err!=nil{return nil,err}
 if len(raw)==0||len(raw)>MaxStaticDiscoveryDatasetBytes{return nil,errors.New("discovery download size limit")}
 return raw,nil
}

// FetchDiscoveryDataset downloads once and installs using the existing
// pinned-key and protected local state checks. Sample the clock AFTER
// download. Failed transport or authentication never replaces valid state.
// The caller owns the trusted clock and key; no automatic bootstrap.
func FetchDiscoveryDataset(ctx context.Context,root string,o DiscoveryInstallOptions)(DiscoveryInstallReport,error){
 if ctx==nil||root==""||len(o.Key)!=ed25519.PublicKeySize||!o.At.IsZero(){return DiscoveryInstallReport{},errors.New("fetch requires context, state, pinned key and no time override")}
 raw,err:=DownloadDiscoveryDataset(ctx);if err!=nil{return DiscoveryInstallReport{},err}
 if err:=ctx.Err();err!=nil{return DiscoveryInstallReport{},err}
 o.At=time.Now().UTC().Truncate(time.Second)
 return InstallDiscoveryDataset(root,raw,o)
}
