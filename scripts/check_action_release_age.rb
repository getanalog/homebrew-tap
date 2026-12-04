#!/usr/bin/env ruby
# Read Git objects and publisher metadata before any proposed action runs.
require 'json'
require 'open3'
require 'psych'
require 'time'
require 'uri'

COOLDOWN = 7 * 24 * 60 * 60
EXCEPTIONS = '.github/action_security_exceptions.json'.freeze
ACTION = %r{\A([a-z0-9][a-z0-9-]*/[a-z0-9_.-]+(?:/[a-z0-9_.-]+)*)@([0-9a-f]{40})\z}i
TAG = /# ratchet:([^@\s]+)@([a-z0-9][a-z0-9._+\/-]*)\s*\z/i
ADVISORY = /\A(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\z/

def read(*command)
  output, status = Open3.capture2(*command)
  raise "#{command.join(' ')} failed" unless status.success?

  output
end

def uses_nodes(node, &block)
  if node.is_a?(Psych::Nodes::Mapping)
    node.children.each_slice(2) do |key, value|
      block.call(value) if key.is_a?(Psych::Nodes::Scalar) && key.value == 'uses'
    end
  end
  node.children&.each { |child| uses_nodes(child, &block) }
end

def action_pins(revision)
  pins = {}
  paths = read('git', 'ls-tree', '-r', '--name-only', '-z', revision).split("\0")
  paths.grep(%r{\A\.github/workflows/[^/]+\.ya?ml\z|(?:\A|/)action\.ya?ml\z}).each do |path|
    source = read('git', 'show', "#{revision}:#{path}")
    lines = source.lines
    uses_nodes(Psych.parse_stream(source, filename: path)) do |node|
      value = node.is_a?(Psych::Nodes::Scalar) ? node.value : nil
      next if value&.start_with?('./')

      location = "#{path}:#{node.start_line + 1}"
      pin = ACTION.match(value.to_s)
      tag = TAG.match(lines.fetch(node.start_line))
      unless pin && tag && pin[1] == tag[1]
        raise "#{location} needs a full action SHA with a matching ratchet:owner/action@tag comment"
      end

      id = [pin[1], pin[2].downcase]
      raise "#{location} gives #{id.join('@')} conflicting release tags" if pins.key?(id) && pins[id] != tag[2]

      pins[id] = tag[2]
    end
  end
  pins
end

def security_exceptions(base)
  return {} if read('git', 'ls-tree', base, EXCEPTIONS).empty?

  JSON.parse(read('git', 'show', "#{base}:#{EXCEPTIONS}")).to_h do |entry|
    action, sha, advisory = entry.values_at('action', 'sha', 'advisory')
    unless ACTION.match?("#{action}@#{sha}") && ADVISORY.match?(advisory.to_s)
      raise "#{EXCEPTIONS} requires an action, a full SHA, and a CVE or GHSA advisory"
    end

    [[action, sha.downcase], advisory]
  end
end

def published_at(action, sha, tag)
  repo = action.split('/').first(2).join('/')
  encoded_tag = URI.encode_www_form_component(tag)
  release = JSON.parse(read('gh', 'api', "repos/#{repo}/releases/tags/#{encoded_tag}"))
  if release['tag_name'] != tag || release['draft'] != false || release['prerelease'] != false
    raise "#{repo}@#{tag} needs a stable GitHub Release"
  end

  ref = URI.encode_www_form_component("refs/tags/#{tag}")
  tagged_commit = JSON.parse(read('gh', 'api', "repos/#{repo}/commits/#{ref}")).fetch('sha')
  raise "#{action}@#{tag} resolves to #{tagged_commit}, expected #{sha}" unless tagged_commit == sha

  Time.iso8601(release.fetch('published_at').to_s)
end

begin
  base, candidate, as_of = ARGV
  abort 'Usage: check_action_release_age.rb BASE CANDIDATE [AS_OF_UTC]' unless base && candidate && ARGV.length <= 3

  now = as_of ? Time.iso8601(as_of) : Time.now
  baseline = action_pins(base)
  exceptions = security_exceptions(base)
  pins = action_pins(candidate)
  (pins.keys - baseline.keys).each do |action, sha|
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
  puts 'Action release age check passed'
rescue RuntimeError, ArgumentError, KeyError, JSON::ParserError, Psych::SyntaxError => e
  abort "Action release age check refused: #{e.message}"
end
