import {defineConfig} from "vite"
import react from "@vitejs/plugin-react"
export default defineConfig({
 plugins:[react()],
 build:{outDir:"../src/piedmont_scrub/static",emptyOutDir:true},
 server:{host:"127.0.0.1",proxy:{"/api":{target:"http://127.0.0.1:8741",changeOrigin:true, configure(proxy){proxy.on("proxyReq",req=>req.setHeader("origin","http://127.0.0.1:8741"))}}}}
})
