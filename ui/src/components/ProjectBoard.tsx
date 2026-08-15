import type { ProjectSummary } from '../types'
import { ProjectCard } from './ProjectCard'

interface ProjectBoardProps {
  projects: ProjectSummary[]
}

export function ProjectBoard({ projects }: ProjectBoardProps) {
  return (
    <section className="grid gap-4">
      {projects.map((project) => (
        <ProjectCard key={project.name} projectSummary={project} />
      ))}
    </section>
  )
}

