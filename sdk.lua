-- VexzKey V14. Client-side checks can be modified by the client.
local Http = game:GetService("HttpService")
local root = "https://key.qh123.workers.dev/api/"
local sdk = {}
local send = request or http_request
local current
local function failure(message)
    return {valid=false, message=message}
end

-- One random installation identifier. No hardware serial or account information.
local function installId()
    local path = "vexzkey-install-v1.txt"
    if not (readfile and writefile and isfile) then
        error("Cần readfile, writefile và isfile")
    end
    if not isfile(path) then
        local id = (Http:GenerateGUID(false)..Http:GenerateGUID(false)):gsub("-", ""):lower()
        writefile(path, id)
    end
    local id = readfile(path)
    assert(#id == 64 and id:match("^%x+$"))
    return id:lower()
end

local function post(route, data)
    local ok, response = pcall(function()
        return send({
            Url=root..route, Method="POST",
            Headers={["Content-Type"]="application/json"},
            Body=Http:JSONEncode(data)
        })
    end)
    if not ok or type(response)~="table" then return failure("Không kết nối được máy chủ.") end
    local parsed, body = pcall(function() return Http:JSONDecode(response.Body) end)
    if not parsed or type(body)~="table" then return failure("Máy chủ trả dữ liệu không hợp lệ.") end
    if response.StatusCode~=200 or body.valid~=true or type(body.token)~="string"
        or #body.token~=64 or type(body.ttlMs)~="number" or body.ttlMs<=0 then
        return failure(body.error or "Phiên xác thực không hợp lệ.")
    end
    return body
end

function sdk:Verify(key, pair)
    if not send then return failure("Môi trường thiếu request hoặc http_request.") end
    if type(key)~="string" or key=="" then return failure("Hãy nhập key.") end
    if current and current.valid then return failure("Hãy Stop phiên đang chạy trước.") end
    local ok, id = pcall(installId)
    if not ok then return failure("Không lưu được mã cài đặt. Kiểm tra isfile, readfile và writefile.") end
    local started = time()
    local result = post("roblox-verify",{key=key,installation=id,pair=pair})
    if not result.valid then return result end
    local session = {valid=true, expiry=result.expiry, message="Key hợp lệ"}
    local token = result.token
    local deadline = started + result.ttlMs/1000
    local function finish(reason)
        if not session.valid then return end
        session.valid=false
        session.message=reason
        token=nil
        if session.OnRevoked then task.spawn(session.OnRevoked,reason) end
    end
    function session:Stop() finish("Đã dừng phiên.") end
    function session:IsValid()
        if time()>=deadline then finish("Phiên đã hết hạn.") end
        return self.valid
    end
    current=session
    task.spawn(function()
        while session:IsValid() do task.wait(1) end
    end)
    task.spawn(function()
        local nextCheck = started + 60
        while session:IsValid() do
            task.wait(math.max(0,nextCheck-time()))
            if not session:IsValid() then return end
            local sent = time()
            local update = post("roblox-heartbeat",{token=token})
            if not session:IsValid() then return end
            if not update.valid then finish(update.message) return end
            token=update.token
            session.expiry=update.expiry
            deadline=sent+update.ttlMs/1000
            nextCheck=sent+60
        end
    end)
    return session
end
return sdk
