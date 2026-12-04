# frozen_string_literal: true

require "json"
require "open3"
require "psych"
require "time"
require "uri"

# Compare action pins in Git and check the publication time of new pins.
module ActionReleaseAge
  module_function

  COOLDOWN = 7 * 24 * 60 * 60
  EXCEPTIONS = ".github/action_security_exceptions.json"
  PIN_PATTERN = %r{\A([a-z0-9][a-z0-9-]*/[a-z0-9_.-]+(?:/[a-z0-9_.-]+)*)@([0-9a-f]{40})\z}i
  TAG_PATTERN = %r{# ratchet:([^@\s]+)@([a-z0-9][a-z0-9._+/-]*)\s*\z}i
  ADVISORY_PATTERN = /\A(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\z/

  def read(*command)
    output, status = Open3.capture2(*command)
    raise "#{command.join(" ")} failed" unless status.success?

    output
  end

  def uses_nodes(node, &block)
    if node.is_a?(Psych::Nodes::Mapping)
      node.children.each_slice(2) do |key, value|
        yield value if key.is_a?(Psych::Nodes::Scalar) && key.value == "uses"
      end
    end
    node.children&.each { |child| uses_nodes(child, &block) }
  end

  def action_pins(revision)
    pins = {}
    paths = read("git", "ls-tree", "-r", "--name-only", "-z", revision).split("\0")
    paths.grep(%r{\A\.github/workflows/[^/]+\.ya?ml\z|(?:\A|/)action\.ya?ml\z}).each do |path|
      source = read("git", "show", "#{revision}:#{path}")
      lines = source.lines
      uses_nodes(Psych.parse_stream(source, filename: path)) do |node|
        value = node.value if node.is_a?(Psych::Nodes::Scalar)
        next if value&.start_with?("./")

        line_number = node.start_line + 1
        location = "#{path}:#{line_number}"
        pin = PIN_PATTERN.match(value.to_s)
        tag = TAG_PATTERN.match(lines.fetch(node.start_line))
        if !pin || !tag || pin[1] != tag[1]
          raise "#{location} needs a full action SHA with a matching ratchet:owner/action@tag comment"
        end

        id = [pin[1], pin[2].downcase]
        raise "#{location} gives #{id.join("@")} conflicting release tags" if pins.key?(id) && pins[id] != tag[2]

        pins[id] = tag[2]
      end
    end
    pins
  end

  def security_exceptions(revision)
    return {} if read("git", "ls-tree", revision, EXCEPTIONS).empty?

    records = JSON.parse(read("git", "show", "#{revision}:#{EXCEPTIONS}"))
    raise "#{EXCEPTIONS} must contain a JSON array" unless records.is_a?(Array)

    records.to_h do |entry|
      raise "#{EXCEPTIONS} entries must be JSON objects" unless entry.is_a?(Hash)

      action, sha, advisory = entry.values_at("action", "sha", "advisory")
      if !action.is_a?(String) || !sha.is_a?(String) || !advisory.is_a?(String) ||
         !PIN_PATTERN.match?("#{action}@#{sha}") || !ADVISORY_PATTERN.match?(advisory)
        raise "#{EXCEPTIONS} requires an action, a full SHA, and a CVE or GHSA advisory"
      end

      [[action, sha.downcase], advisory]
    end
  end

  def published_at(action, sha, tag)
    repo = action.split("/").first(2).join("/")
    encoded_tag = URI.encode_www_form_component(tag)
    release = JSON.parse(read("gh", "api", "repos/#{repo}/releases/tags/#{encoded_tag}"))
    if release["tag_name"] != tag || release["draft"] != false || release["prerelease"] != false
      raise "#{repo}@#{tag} needs a stable GitHub Release"
    end

    ref = URI.encode_www_form_component("refs/tags/#{tag}")
    tagged_commit = JSON.parse(read("gh", "api", "repos/#{repo}/commits/#{ref}")).fetch("sha")
    raise "#{action}@#{tag} resolves to #{tagged_commit}, expected #{sha}" if tagged_commit != sha

    Time.iso8601(release.fetch("published_at").to_s)
  end

  def run(args)
    base, candidate, as_of = args
    if !base || !candidate || args.length > 3
      abort "Usage: check_action_release_age.rb BASE CANDIDATE [AS_OF_UTC]"
    end

    now = as_of ? Time.iso8601(as_of) : Time.now
    baseline = action_pins(base)
    pins = action_pins(candidate)
    security_exceptions(candidate)
    new_pins = pins.keys - baseline.keys
    exceptions = new_pins.empty? ? {} : security_exceptions(base)
    new_pins.each do |action, sha|
      tag = pins.fetch([action, sha])
      published = published_at(action, sha, tag)
      eligible_at = published + COOLDOWN
      if now >= eligible_at
        puts "#{action}@#{tag} eligible (published #{published.utc.iso8601})"
      elsif (advisory = exceptions[[action, sha]]) && now >= published
        puts "#{action}@#{tag} admitted by the reviewed #{advisory} exception"
      else
        raise "#{action}@#{tag} is too young to run (published #{published.utc.iso8601}); " \
              "rerun checks at or after #{eligible_at.utc.iso8601}"
      end
    end
    puts "Action release age check passed"
  rescue RuntimeError, ArgumentError, KeyError, JSON::ParserError => e
    abort "Action release age check refused: #{e.message}"
  end
end

ActionReleaseAge.run(ARGV)
