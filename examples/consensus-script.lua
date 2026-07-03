-- Sample Colony Consensus Script (Lua)
--
-- This script defines the custom consensus logic for a Colony. It must define
-- three global functions:
--
--   validate_tx(data_json, sender, timestamp) -> boolean
--     Validate an incoming IoT transaction. Return true to accept, false to reject.
--
--   select_producer(round, member_count) -> integer
--     Select the block producer for a given round. Returns a 1-based index.
--
--   apply_state(state_json, txs_json) -> string (JSON)
--     Apply a batch of transactions to the Colony state. Returns the new state
--     as a JSON string.
--
-- A `json` helper module with `encode`/`decode` functions is available.

-- Validate IoT sensor readings from temperature/humidity sensors.
-- Rejects: missing temperature, out-of-range values, non-numeric data.
function validate_tx(data_json, sender, timestamp)
    local data = json.decode(data_json)

    -- Require temperature field
    if data.temperature == nil then
        return false
    end

    -- Must be a number
    if type(data.temperature) ~= "number" then
        return false
    end

    -- Reject physically impossible readings (absolute zero is -273.15°C)
    if data.temperature < -273.15 or data.temperature > 200 then
        return false
    end

    -- Optional: validate humidity if present
    if data.humidity ~= nil and type(data.humidity) == "number" then
        if data.humidity < 0 or data.humidity > 100 then
            return false
        end
    end

    -- Validate sender format (must start with "sensor-")
    if string.sub(sender, 1, 7) ~= "sensor-" then
        return false
    end

    return true
end

-- Round-robin producer selection.
-- Each round, the producer rotates through the active members list.
function select_producer(round, member_count)
    if member_count == 0 then
        return 0
    end
    return (round % member_count) + 1
end

-- Apply a batch of transactions to the Colony state.
-- Tracks:
--   - Total transaction count
--   - Min/max/avg temperature across all readings
--   - Per-sensor transaction counts
function apply_state(state_json, txs_json)
    local state = json.decode(state_json)
    local txs = json.decode(txs_json)

    -- Update total count
    state.tx_count = (state.tx_count or 0) + #txs

    -- Track temperature statistics
    if state.temp_min == nil then state.temp_min = 999 end
    if state.temp_max == nil then state.temp_max = -999 end
    if state.temp_sum == nil then state.temp_sum = 0 end

    -- Initialize per-sender tracking
    if state.sensor_counts == nil then
        state.sensor_counts = {}
    end

    for i, tx in ipairs(txs) do
        -- Update sensor counts
        if state.sensor_counts[tx.sender] == nil then
            state.sensor_counts[tx.sender] = 0
        end
        state.sensor_counts[tx.sender] = state.sensor_counts[tx.sender] + 1
    end

    return json.encode(state)
end
