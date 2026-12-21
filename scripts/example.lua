-- Sample Aether script; run with: aether --script scripts\example.lua
-- The API is read-only: it inspects the game, it does not change it.

print("hello from aether")
print("game is", game)

for _, child in ipairs(game:GetChildren()) do
    print("  service", child.Name, child.ClassName)
end

if workspace then
    print("workspace has", #workspace:GetChildren(), "children")
    for _, child in ipairs(workspace:GetChildren()) do
        print("  first child", child.Name, child.ClassName)
        break
    end
end

local players = game:GetService("Players")
print("players service:", players)

task.delay(1, function()
    print("one second later, still watching")
end)
